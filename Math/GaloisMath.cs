using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace AlgAesGcm.Math
{
    public class GaloisMath
    {
        private const byte R = 0xE1;  //constanta ce afecteaza bitul din stanga, dupa ce bitul pierdut in urma shiftarii la dreapta, in cazul in care bit ul avea valoarea 1
                                      //R ^ bitul din stanga
        public byte[] Multiply(byte[] x, byte[] y)
        {
            byte[] z = new byte[16];  //rezultatul final
            byte[] v = new byte[16];  //copie a lui y

            for(int i = 0; i < y.Length; i++)
            {
                v[i] = y[i];
            }

            for (int i = 0; i < 16; i++)   //se parcurg fiecare octet din x de la stanga la dreapta
            {
                for (int bit = 7; bit >= 0; bit--)  //parcurgere bit cu bit de la stanga la dreapta
                {
                    bool ok = false;
                    if ((x[i] & (1 << bit)) != 0)   //verificam daca bitul curent este 1
                    {
                        ok = true;
                    }

                    if(ok == true) 
                    {
                        for(int j = 0; j < 16; j++)                     
                        {
                            z[j] ^= v[j];
                        }
                    }
                    
                    bool cmdd = (v[15] & 0x01) == 1; //verfic daca bitul cel mai din dreapta este 1
                    ShiftRightBit(v);
                    if (cmdd)
                    {
                        v[0] ^= R;  //bitul 1 pierdut, deci se face XOR cu R pe partea stanga
                                    //1110 0001 ^ 0xxx xxxx
                    }
                }
            }

            return z;
        }

        private void ShiftRightBit(byte[] v)
        {
            for(int i = 15; i > 0; i--)  //parcurgem octeti de la drp la stg
            {
                byte bit = (byte)(v[i - 1] & 0x01);   //se salveaza bit-ul cel mai din drapta al octetului din stanga
                v[i] >>= 1;                           //shift dreapta al octetului curent
                v[i] |= (byte)(bit << 7);             //se adauga bit salvat la stg octetului curent
            }                                         // 1010 0011 0101 0011 --> *101 0001 1010 1001
            v[0] >>= 1;
        }
    }
}
