using AlgAesGcm.Core;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.IO;
using System.Security.Cryptography;

namespace AlgAesGcm.Utils
{
    public class FileHandler
    {
        private GcmMode gcm;
        public FileHandler() 
        {
            gcm = new GcmMode();
        }

        public void EncryptFile(string inputFilePath, string outputFilePath, byte[] key)
        {
            byte[] iv = new byte[12];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(iv);
            }

            byte[] fileData = File.ReadAllBytes(inputFilePath);
            byte[] encryptedData = gcm.Encrypt(fileData, key, iv); //textul + tag
            byte[] finalFileData = new byte[encryptedData.Length + iv.Length]; //iv + textul + tag
            for(int i = 0; i < iv.Length; i++)
            {
                finalFileData[i] = iv[i];
            }
            for(int i = iv.Length; i < finalFileData.Length; i++)
            {
                finalFileData[i] = encryptedData[i - iv.Length];
            }
            File.WriteAllBytes(outputFilePath, finalFileData);
        }

        public void DecryptFile(string inputFilePath, string outputFilePath, byte[] key)
        {

            byte[] encryptedData = File.ReadAllBytes(inputFilePath);
            byte[] iv = new byte[12];
            byte[] encryptedDataMid = new byte[encryptedData.Length - iv.Length];
            for (int i = 0; i < iv.Length; i++)
            {
                iv[i] = encryptedData[i];
            }
            for(int i = iv.Length; i < encryptedData.Length; i++)
            {
                encryptedDataMid[i - iv.Length] = encryptedData[i];
            }

            byte[] decryptedData = gcm.Decrypt(encryptedDataMid, key, iv);
            File.WriteAllBytes(outputFilePath, decryptedData);

        }
    }
}
