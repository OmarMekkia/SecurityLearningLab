using System;
using System.Security.Cryptography;
using System.Text;

namespace SecurityLearningLab.Services
{
    public static class HashingService
    {
        // ── SHA-256 (Current Standard) ──
        public static string ComputeSha256(string input)
        {
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(input));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        // ── SHA-512 (Current Standard) ──
        public static string ComputeSha512(string input)
        {
            byte[] hash = SHA512.HashData(Encoding.UTF8.GetBytes(input));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        // ── HMAC-SHA256 (Current Standard, Keyed Hash) ──
        public static string ComputeHmacSha256(string input, string key)
        {
            byte[] keyBytes = Encoding.UTF8.GetBytes(key);
            byte[] hash = HMACSHA256.HashData(keyBytes, Encoding.UTF8.GetBytes(input));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        // ── SHA-384 (Current Standard) ──
        public static string ComputeSha384(string input)
        {
            byte[] hash = SHA384.HashData(Encoding.UTF8.GetBytes(input));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        // ── HMAC-SHA512 (Current Standard, Keyed Hash) ──
        public static string ComputeHmacSha512(string input, string key)
        {
            byte[] keyBytes = Encoding.UTF8.GetBytes(key);
            byte[] hash = HMACSHA512.HashData(keyBytes, Encoding.UTF8.GetBytes(input));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        // ── MD5 (Deprecated) ──
        public static string ComputeMd5(string input)
        {
#pragma warning disable CA1850 // Prefer static HashData method
            byte[] hash = MD5.HashData(Encoding.UTF8.GetBytes(input));
#pragma warning restore CA1850
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        // ── SHA-1 (Deprecated) ──
        public static string ComputeSha1(string input)
        {
#pragma warning disable CA1850
            byte[] hash = SHA1.HashData(Encoding.UTF8.GetBytes(input));
#pragma warning restore CA1850
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        // ── CRC32 (Not cryptographic) ──
        public static string ComputeCrc32(string input)
        {
            byte[] data = Encoding.UTF8.GetBytes(input);
            uint crc = 0xFFFFFFFF;
            foreach (byte b in data)
            {
                crc ^= b;
                for (int i = 0; i < 8; i++)
                {
                    if ((crc & 1) != 0)
                        crc = (crc >> 1) ^ 0xEDB88320;
                    else
                        crc >>= 1;
                }
            }
            crc ^= 0xFFFFFFFF;
            return crc.ToString("x8");
        }
    }
}
