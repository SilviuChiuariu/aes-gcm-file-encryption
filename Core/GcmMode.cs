using AlgAesGcm.Math;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace AlgAesGcm.Core
{
    public class GcmMode
    {
        public byte[] Encrypt(byte[] plaintext, byte[] key, byte[] iv)
        {
           
            if (key.Length != 16) throw new ArgumentException("Cheia trebuie să aibă fix 16 octeți.");
            //vector de initializare
            //iv are 12 octeti, ce o sa fie genrati random, de fiecare data cand se cripteaza ceva, pentru ca acelasi fisier cripat de doua ori sa nu aiba acelasi cyphertext
            //ultimii 4 octeti (cei de la 12 la 16) reprezinta un contor, ce numara blocuri de 16 octeti din fisierul meu (se pot numara 2 la putera 32 (4 * 8 oct))
            if (iv.Length != 12) throw new ArgumentException("IV-ul trebuie să aibă fix 12 octeți.");  

            // instantiem un obiect aes
            Aes128 aes = new Aes128();
            byte[] expandedKey = aes.ExpandKey(key);

            // contorul de 16 octeti
            byte[] counterBlock = new byte[16];
            for(int i = 0; i < iv.Length; i++)
            {
                counterBlock[i] = iv[i];
            }

            // contorul incepe de la 2, val 0 este criptata intern, folosita pentru a genera o cheie H, pentru calcularea tag-ului de autentificare
            // dupa ce se terminia de criptat tot fisierul si calc tag-ul de autentificare, tag-ul este criptat folosind de blocul de contor de la val 1
            counterBlock[15] = 0x02;

            byte[] ciphertext = new byte[plaintext.Length];

            // parcurgem fisierul din 16 in 16 octeti
            for (int i = 0; i < plaintext.Length; i += 16)
            {
                // textul criptat = EncryptBlock(counterBlock) ^ plaintext

                byte[] encryptedCounter = aes.EncryptBlock(counterBlock, expandedKey);
                int size = plaintext.Length - i < 16 ? plaintext.Length - i : 16;
                for (int j = 0; j < size; j++)
                {
                    ciphertext[i + j] = (byte)(encryptedCounter[j] ^ plaintext[i + j]);
                }
                
                for (int j = 15; j >= 12; j--)     
                {
                    if (counterBlock[j] == 0xFF)   // 1111 1111 
                    {
                        counterBlock[j] = 0x00;
                    }
                    else
                    {
                        counterBlock[j]++;
                        break;
                    }
                }
            }
            byte[] tag = CalculateTag(ciphertext, expandedKey, iv);
            byte[] ciphertextTag = new byte[ciphertext.Length + tag.Length];
            for(int i = 0; i < ciphertext.Length; i++)
            {
                ciphertextTag[i] = ciphertext[i];
            }

            for(int i = 0; i < tag.Length; i++)
            {
                ciphertextTag[ciphertext.Length + i] = tag[i];
            }
            return ciphertextTag;

        }

        public byte[] Decrypt(byte[] ciphertextTag, byte[] key, byte[] iv)
        {
            if (key.Length != 16) throw new ArgumentException("Cheia trebie sa aiba 16 bytes");
            if (iv.Length != 12) throw new ArgumentException("Vectorul de initializare trebuie sa aiba 12 bytes");
            if (ciphertextTag.Length < 16) throw new ArgumentException("Textul criptat trebuie sa aiba cel putin 16 bytes(cel putin Tag ul)");

            Aes128 aes = new Aes128();
            byte[] expandedKey = aes.ExpandKey(key);

            byte[] tag = new byte[16];
            byte[] ciphertext = new byte[ciphertextTag.Length - 16];
            for(int i = 0; i < ciphertext.Length; i++)
            {
                ciphertext[i] = ciphertextTag[i];
            }
            for(int i = ciphertextTag.Length - 16; i < ciphertextTag.Length; i++)
            {
                tag[i - ciphertextTag.Length + 16] = ciphertextTag[i];
            }

            byte[] calculateTag = CalculateTag(ciphertext, expandedKey, iv);
            for(int i = 0; i < calculateTag.Length; i++)
            {
                if (tag[i] != calculateTag[i]) throw new ArgumentException("Tag-ul de autentificare nu este valid.");
            }

            byte[] counterBlock = new byte[16];
            for (int i = 0; i < iv.Length; i++)
            {
                counterBlock[i] = iv[i];
            }
            counterBlock[15] = 0x02;

            byte[] text = new byte[ciphertext.Length];
            for(int i = 0; i < ciphertext.Length; i += 16)
            {
                byte[] decryptedBlock = aes.EncryptBlock(counterBlock, expandedKey);    //masca
                int size = ciphertext.Length - i < 16 ? ciphertext.Length - i : 16;
                for(int j = 0; j < size; j++)
                {
                    text[i + j] = (byte)(ciphertext[i + j] ^ decryptedBlock[j]);
                }

                for(int j = 15; j >= 12; j--)
                {
                    if (counterBlock[j] == 0xFF)
                    {
                        counterBlock[j] = 0x00;
                    }
                    else
                    {
                        counterBlock[j]++;
                        break;
                    }
                }
            }
            return text;
        }

        private byte[] CalculateTag(byte[] ciphertext, byte[] expandedKey, byte[] iv)
        {
            Aes128 aes = new Aes128();
            GaloisMath gMath = new GaloisMath();

            byte[] H = new byte[16];
            H = aes.EncryptBlock(H, expandedKey);   //H este rezultatul criptarii unui bloc doar cu zerouri

            byte[] X = new byte[16];

            for (int i = 0; i < ciphertext.Length; i += 16)   //se parcurge bloc cu bloc textul Criptat
            {
                byte[] currentBlock = new byte[16];
                int size = ciphertext.Length - i < 16 ? ciphertext.Length - i : 16;
                for (int j = 0; j < size; j++)
                {
                    currentBlock[j] = ciphertext[i + j];
                }

                for (int j = 0; j < 16; j++)   //adaugi in X blocul curent
                {
                    X[j] ^= currentBlock[j];
                }
                X = gMath.Multiply(X, H);      //blocul curent este inm cu H

            }

            byte[] lengthBlock = new byte[16];             //array de 16 octeti, dar o sa ocupam doar ultimi 8 octeti (primi 8 pt date necriptate)
            long bitLength = (long)ciphertext.Length * 8;  //lungimea in biti a textului criptat (8 octeti)
            for (int i = 0; i < 8; i++)
            {
                lengthBlock[15 - i] = (byte)(bitLength >> (i * 8));  //byte imi ia ultimii 8 biti 
            }

            for(int i = 0; i < 16; i++)      //adaugi in x blocul de lungime
            {
                X[i] ^= lengthBlock[i];
            }
            X = gMath.Multiply(X, H);


            byte[] j0 = new byte[16];      //vector de initializare, ce are pe ultima pozitie valoarea 1, specifica la creearea tag ului
            for(int i = 0; i < 12; i++)
            {
                j0[i] = iv[i];
            }
            j0[15] = 0x01;
            byte[] final = aes.EncryptBlock(j0, expandedKey);  //se cripteaza j0 la fel ca la contor
            byte[] tag = new byte[16];
            for (int i = 0; i < 16; i++)
            {
                tag[i] = (byte)(X[i] ^ final[i]);              //tag = X ^ EncryptBlock(j0)
            }
            return tag;
        }

    }
}
