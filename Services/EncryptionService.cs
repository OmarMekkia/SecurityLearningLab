using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace SecurityLearningLab.Services
{
    public static class EncryptionService
    {
        private const int KeyDerivationIterations = 100_000;
        private const int SaltSize = 16;

        // ── AES-256 (Current Standard) ──
        public static string AesEncrypt(string plaintext, string password)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(32); // 256-bit key
            byte[] iv = keyDeriver.GetBytes(16);  // 128-bit IV

            using var aes = Aes.Create();
            aes.Key = key;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using var encryptor = aes.CreateEncryptor();
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);

            // Format: salt + ciphertext → Base64
            byte[] result = new byte[salt.Length + cipherBytes.Length];
            Buffer.BlockCopy(salt, 0, result, 0, salt.Length);
            Buffer.BlockCopy(cipherBytes, 0, result, salt.Length, cipherBytes.Length);
            return Convert.ToBase64String(result);
        }

        public static string AesDecrypt(string cipherBase64, string password)
        {
            byte[] combined = Convert.FromBase64String(cipherBase64);

            byte[] salt = new byte[SaltSize];
            Buffer.BlockCopy(combined, 0, salt, 0, SaltSize);

            byte[] cipherBytes = new byte[combined.Length - SaltSize];
            Buffer.BlockCopy(combined, SaltSize, cipherBytes, 0, cipherBytes.Length);

            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(32);
            byte[] iv = keyDeriver.GetBytes(16);

            using var aes = Aes.Create();
            aes.Key = key;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using var decryptor = aes.CreateDecryptor();
            byte[] plainBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
            return Encoding.UTF8.GetString(plainBytes);
        }

        // ── Triple DES (Being Phased Out) ──
        public static string TripleDesEncrypt(string plaintext, string password)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(24); // 192-bit key
            byte[] iv = keyDeriver.GetBytes(8);   // 64-bit IV

#pragma warning disable SYSLIB0021 // TripleDES is obsolete
            using var tdes = TripleDES.Create();
#pragma warning restore SYSLIB0021
            tdes.Key = key;
            tdes.IV = iv;
            tdes.Mode = CipherMode.CBC;
            tdes.Padding = PaddingMode.PKCS7;

            using var encryptor = tdes.CreateEncryptor();
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);

            byte[] result = new byte[salt.Length + cipherBytes.Length];
            Buffer.BlockCopy(salt, 0, result, 0, salt.Length);
            Buffer.BlockCopy(cipherBytes, 0, result, salt.Length, cipherBytes.Length);
            return Convert.ToBase64String(result);
        }

        public static string TripleDesDecrypt(string cipherBase64, string password)
        {
            byte[] combined = Convert.FromBase64String(cipherBase64);
            byte[] salt = new byte[SaltSize];
            Buffer.BlockCopy(combined, 0, salt, 0, SaltSize);
            byte[] cipherBytes = new byte[combined.Length - SaltSize];
            Buffer.BlockCopy(combined, SaltSize, cipherBytes, 0, cipherBytes.Length);

            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(24);
            byte[] iv = keyDeriver.GetBytes(8);

#pragma warning disable SYSLIB0021
            using var tdes = TripleDES.Create();
#pragma warning restore SYSLIB0021
            tdes.Key = key;
            tdes.IV = iv;
            tdes.Mode = CipherMode.CBC;
            tdes.Padding = PaddingMode.PKCS7;

            using var decryptor = tdes.CreateDecryptor();
            byte[] plainBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
            return Encoding.UTF8.GetString(plainBytes);
        }

        // ── DES (Deprecated) ──
        public static string DesEncrypt(string plaintext, string password)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(8); // 64-bit key (56 effective)
            byte[] iv = keyDeriver.GetBytes(8);  // 64-bit IV

#pragma warning disable SYSLIB0021
            using var des = DES.Create();
#pragma warning restore SYSLIB0021
            des.Key = key;
            des.IV = iv;
            des.Mode = CipherMode.CBC;
            des.Padding = PaddingMode.PKCS7;

            using var encryptor = des.CreateEncryptor();
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);

            byte[] result = new byte[salt.Length + cipherBytes.Length];
            Buffer.BlockCopy(salt, 0, result, 0, salt.Length);
            Buffer.BlockCopy(cipherBytes, 0, result, salt.Length, cipherBytes.Length);
            return Convert.ToBase64String(result);
        }

        public static string DesDecrypt(string cipherBase64, string password)
        {
            byte[] combined = Convert.FromBase64String(cipherBase64);
            byte[] salt = new byte[SaltSize];
            Buffer.BlockCopy(combined, 0, salt, 0, SaltSize);
            byte[] cipherBytes = new byte[combined.Length - SaltSize];
            Buffer.BlockCopy(combined, SaltSize, cipherBytes, 0, cipherBytes.Length);

            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(8);
            byte[] iv = keyDeriver.GetBytes(8);

#pragma warning disable SYSLIB0021
            using var des = DES.Create();
#pragma warning restore SYSLIB0021
            des.Key = key;
            des.IV = iv;
            des.Mode = CipherMode.CBC;
            des.Padding = PaddingMode.PKCS7;

            using var decryptor = des.CreateDecryptor();
            byte[] plainBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
            return Encoding.UTF8.GetString(plainBytes);
        }

        // ── RC2 (Deprecated) ──
        public static string Rc2Encrypt(string plaintext, string password)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(16); // 128-bit key
            byte[] iv = keyDeriver.GetBytes(8);   // 64-bit IV

#pragma warning disable SYSLIB0021
            using var rc2 = RC2.Create();
#pragma warning restore SYSLIB0021
            rc2.Key = key;
            rc2.IV = iv;
            rc2.Mode = CipherMode.CBC;
            rc2.Padding = PaddingMode.PKCS7;

            using var encryptor = rc2.CreateEncryptor();
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);

            byte[] result = new byte[salt.Length + cipherBytes.Length];
            Buffer.BlockCopy(salt, 0, result, 0, salt.Length);
            Buffer.BlockCopy(cipherBytes, 0, result, salt.Length, cipherBytes.Length);
            return Convert.ToBase64String(result);
        }

        public static string Rc2Decrypt(string cipherBase64, string password)
        {
            byte[] combined = Convert.FromBase64String(cipherBase64);
            byte[] salt = new byte[SaltSize];
            Buffer.BlockCopy(combined, 0, salt, 0, SaltSize);
            byte[] cipherBytes = new byte[combined.Length - SaltSize];
            Buffer.BlockCopy(combined, SaltSize, cipherBytes, 0, cipherBytes.Length);

            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(16);
            byte[] iv = keyDeriver.GetBytes(8);

#pragma warning disable SYSLIB0021
            using var rc2 = RC2.Create();
#pragma warning restore SYSLIB0021
            rc2.Key = key;
            rc2.IV = iv;
            rc2.Mode = CipherMode.CBC;
            rc2.Padding = PaddingMode.PKCS7;

            using var decryptor = rc2.CreateDecryptor();
            byte[] plainBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
            return Encoding.UTF8.GetString(plainBytes);
        }

        // ── AES-128 (Current Standard - shorter key) ──
        public static string Aes128Encrypt(string plaintext, string password)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(16); // 128-bit key
            byte[] iv = keyDeriver.GetBytes(16);

            using var aes = Aes.Create();
            aes.Key = key;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using var encryptor = aes.CreateEncryptor();
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);

            byte[] result = new byte[salt.Length + cipherBytes.Length];
            Buffer.BlockCopy(salt, 0, result, 0, salt.Length);
            Buffer.BlockCopy(cipherBytes, 0, result, salt.Length, cipherBytes.Length);
            return Convert.ToBase64String(result);
        }

        public static string Aes128Decrypt(string cipherBase64, string password)
        {
            byte[] combined = Convert.FromBase64String(cipherBase64);
            byte[] salt = new byte[SaltSize];
            Buffer.BlockCopy(combined, 0, salt, 0, SaltSize);
            byte[] cipherBytes = new byte[combined.Length - SaltSize];
            Buffer.BlockCopy(combined, SaltSize, cipherBytes, 0, cipherBytes.Length);

            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(16);
            byte[] iv = keyDeriver.GetBytes(16);

            using var aes = Aes.Create();
            aes.Key = key;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using var decryptor = aes.CreateDecryptor();
            byte[] plainBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
            return Encoding.UTF8.GetString(plainBytes);
        }

        // ── AES-GCM (Authenticated Encryption) ──
        public static string AesGcmEncrypt(string plaintext, string password)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(32);
            byte[] nonce = RandomNumberGenerator.GetBytes(12); // 96-bit nonce

            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] cipherBytes = new byte[plainBytes.Length];
            byte[] tag = new byte[16]; // 128-bit auth tag

            using var aesGcm = new AesGcm(key, 16);
            aesGcm.Encrypt(nonce, plainBytes, cipherBytes, tag);

            // Format: salt(16) + nonce(12) + tag(16) + ciphertext → Base64
            byte[] result = new byte[salt.Length + nonce.Length + tag.Length + cipherBytes.Length];
            int offset = 0;
            Buffer.BlockCopy(salt, 0, result, offset, salt.Length); offset += salt.Length;
            Buffer.BlockCopy(nonce, 0, result, offset, nonce.Length); offset += nonce.Length;
            Buffer.BlockCopy(tag, 0, result, offset, tag.Length); offset += tag.Length;
            Buffer.BlockCopy(cipherBytes, 0, result, offset, cipherBytes.Length);
            return Convert.ToBase64String(result);
        }

        public static string AesGcmDecrypt(string cipherBase64, string password)
        {
            byte[] combined = Convert.FromBase64String(cipherBase64);

            byte[] salt = new byte[SaltSize];
            byte[] nonce = new byte[12];
            byte[] tag = new byte[16];

            int offset = 0;
            Buffer.BlockCopy(combined, offset, salt, 0, salt.Length); offset += salt.Length;
            Buffer.BlockCopy(combined, offset, nonce, 0, nonce.Length); offset += nonce.Length;
            Buffer.BlockCopy(combined, offset, tag, 0, tag.Length); offset += tag.Length;

            byte[] cipherBytes = new byte[combined.Length - offset];
            Buffer.BlockCopy(combined, offset, cipherBytes, 0, cipherBytes.Length);

            using var keyDeriver = new Rfc2898DeriveBytes(password, salt, KeyDerivationIterations, HashAlgorithmName.SHA256);
            byte[] key = keyDeriver.GetBytes(32);

            byte[] plainBytes = new byte[cipherBytes.Length];
            using var aesGcm = new AesGcm(key, 16);
            aesGcm.Decrypt(nonce, cipherBytes, tag, plainBytes);
            return Encoding.UTF8.GetString(plainBytes);
        }

        // ── XOR Cipher (Educational - Very Weak) ──
        public static string XorEncrypt(string plaintext, string password)
        {
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
            byte[] keyBytes = Encoding.UTF8.GetBytes(password);
            byte[] result = new byte[plainBytes.Length];
            for (int i = 0; i < plainBytes.Length; i++)
            {
                result[i] = (byte)(plainBytes[i] ^ keyBytes[i % keyBytes.Length]);
            }
            return Convert.ToBase64String(result);
        }

        public static string XorDecrypt(string cipherBase64, string password)
        {
            byte[] cipherBytes = Convert.FromBase64String(cipherBase64);
            byte[] keyBytes = Encoding.UTF8.GetBytes(password);
            byte[] result = new byte[cipherBytes.Length];
            for (int i = 0; i < cipherBytes.Length; i++)
            {
                result[i] = (byte)(cipherBytes[i] ^ keyBytes[i % keyBytes.Length]);
            }
            return Encoding.UTF8.GetString(result);
        }
    }
}
