using System;
using System.Linq;
using System.Text;
using System.Web;

namespace SecurityLearningLab.Services
{
    public static class EncodingService
    {
        // ── Base64 ──
        public static string Base64Encode(string input)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(input));
        }

        public static string Base64Decode(string input)
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(input));
        }

        // ── URL Encoding ──
        public static string UrlEncode(string input)
        {
            return Uri.EscapeDataString(input);
        }

        public static string UrlDecode(string input)
        {
            return Uri.UnescapeDataString(input);
        }

        // ── Hexadecimal ──
        public static string HexEncode(string input)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(input);
            StringBuilder sb = new StringBuilder(bytes.Length * 3);
            for (int i = 0; i < bytes.Length; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.Append(bytes[i].ToString("X2"));
            }
            return sb.ToString();
        }

        public static string HexDecode(string input)
        {
            string cleaned = input.Replace(" ", "").Replace("-", "");
            if (cleaned.Length % 2 != 0)
                throw new FormatException("Hex string must have an even number of characters.");

            byte[] bytes = new byte[cleaned.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] = Convert.ToByte(cleaned.Substring(i * 2, 2), 16);
            }
            return Encoding.UTF8.GetString(bytes);
        }

        // ── UUEncoding (Deprecated) ──
        public static string UUEncode(string input)
        {
            byte[] data = Encoding.UTF8.GetBytes(input);
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("begin 644 data");

            int offset = 0;
            while (offset < data.Length)
            {
                int lineLen = Math.Min(45, data.Length - offset);
                sb.Append((char)(lineLen + 32));

                for (int i = 0; i < lineLen; i += 3)
                {
                    byte b0 = data[offset + i];
                    byte b1 = (i + 1 < lineLen) ? data[offset + i + 1] : (byte)0;
                    byte b2 = (i + 2 < lineLen) ? data[offset + i + 2] : (byte)0;

                    sb.Append((char)(((b0 >> 2) & 0x3F) + 32));
                    sb.Append((char)((((b0 << 4) | (b1 >> 4)) & 0x3F) + 32));
                    sb.Append((char)((((b1 << 2) | (b2 >> 6)) & 0x3F) + 32));
                    sb.Append((char)((b2 & 0x3F) + 32));
                }
                sb.AppendLine();
                offset += lineLen;
            }

            sb.AppendLine("`");
            sb.AppendLine("end");
            return sb.ToString();
        }

        public static string UUDecode(string input)
        {
            var lines = input.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            var dataLines = lines
                .SkipWhile(l => l.StartsWith("begin", StringComparison.OrdinalIgnoreCase))
                .TakeWhile(l => !l.Equals("end", StringComparison.OrdinalIgnoreCase) && l != "`")
                .ToList();

            // If "begin" line was first, skip it
            if (lines.Length > 0 && lines[0].StartsWith("begin", StringComparison.OrdinalIgnoreCase))
            {
                dataLines = lines.Skip(1)
                    .TakeWhile(l => !l.Equals("end", StringComparison.OrdinalIgnoreCase) && l != "`")
                    .ToList();
            }

            using var ms = new System.IO.MemoryStream();
            foreach (var line in dataLines)
            {
                if (line.Length == 0) continue;
                int lineLen = line[0] - 32;
                if (lineLen <= 0) continue;

                int idx = 1;
                int decoded = 0;
                while (decoded < lineLen && idx + 3 < line.Length + 1)
                {
                    int c0 = (idx < line.Length) ? (line[idx] - 32) & 0x3F : 0;
                    int c1 = (idx + 1 < line.Length) ? (line[idx + 1] - 32) & 0x3F : 0;
                    int c2 = (idx + 2 < line.Length) ? (line[idx + 2] - 32) & 0x3F : 0;
                    int c3 = (idx + 3 < line.Length) ? (line[idx + 3] - 32) & 0x3F : 0;

                    if (decoded < lineLen) ms.WriteByte((byte)((c0 << 2) | (c1 >> 4)));
                    decoded++;
                    if (decoded < lineLen) ms.WriteByte((byte)((c1 << 4) | (c2 >> 2)));
                    decoded++;
                    if (decoded < lineLen) ms.WriteByte((byte)((c2 << 6) | c3));
                    decoded++;

                    idx += 4;
                }
            }
            return Encoding.UTF8.GetString(ms.ToArray());
        }

        // ── ASCII85 / Base85 ──
        public static string Ascii85Encode(string input)
        {
            byte[] data = Encoding.UTF8.GetBytes(input);
            StringBuilder sb = new StringBuilder();
            sb.Append("<~");

            int padding = (4 - data.Length % 4) % 4;
            byte[] padded = new byte[data.Length + padding];
            Array.Copy(data, padded, data.Length);

            for (int i = 0; i < padded.Length; i += 4)
            {
                uint value = ((uint)padded[i] << 24) | ((uint)padded[i + 1] << 16) |
                             ((uint)padded[i + 2] << 8) | padded[i + 3];

                if (value == 0 && i + 4 <= data.Length)
                {
                    sb.Append('z');
                }
                else
                {
                    char[] encoded = new char[5];
                    for (int j = 4; j >= 0; j--)
                    {
                        encoded[j] = (char)(value % 85 + 33);
                        value /= 85;
                    }
                    int charsToWrite = (i + 4 <= data.Length) ? 5 : data.Length - i + 1;
                    sb.Append(encoded, 0, charsToWrite);
                }
            }

            sb.Append("~>");
            return sb.ToString();
        }

        public static string Ascii85Decode(string input)
        {
            string data = input.Trim();
            if (data.StartsWith("<~")) data = data.Substring(2);
            if (data.EndsWith("~>")) data = data.Substring(0, data.Length - 2);
            data = data.Replace("z", "!!!!!");

            int padding = (5 - data.Length % 5) % 5;
            data += new string('u', padding);

            using var ms = new System.IO.MemoryStream();
            for (int i = 0; i < data.Length; i += 5)
            {
                uint value = 0;
                for (int j = 0; j < 5; j++)
                {
                    value = value * 85 + (uint)(data[i + j] - 33);
                }
                ms.WriteByte((byte)(value >> 24));
                ms.WriteByte((byte)(value >> 16));
                ms.WriteByte((byte)(value >> 8));
                ms.WriteByte((byte)value);
            }

            byte[] result = ms.ToArray();
            int len = result.Length - padding;
            return Encoding.UTF8.GetString(result, 0, len);
        }

        // ── Base32 ──
        private static readonly char[] Base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".ToCharArray();

        public static string Base32Encode(string input)
        {
            byte[] data = Encoding.UTF8.GetBytes(input);
            StringBuilder sb = new StringBuilder();
            int i = 0, index = 0, digit;
            int currByte, nextByte;

            while (i < data.Length)
            {
                currByte = data[i];

                if (index > 3)
                {
                    nextByte = (i + 1 < data.Length) ? data[i + 1] : 0;
                    digit = currByte & (0xFF >> index);
                    index = (index + 5) % 8;
                    digit <<= index;
                    digit |= nextByte >> (8 - index);
                    i++;
                }
                else
                {
                    digit = (currByte >> (8 - (index + 5))) & 0x1F;
                    index = (index + 5) % 8;
                    if (index == 0) i++;
                }
                sb.Append(Base32Chars[digit]);
            }

            int pad = sb.Length % 8;
            if (pad > 0)
            {
                for (int p = 0; p < 8 - pad; p++)
                    sb.Append('=');
            }
            return sb.ToString();
        }

        public static string Base32Decode(string input)
        {
            string encoded = input.TrimEnd('=').ToUpperInvariant();
            using var ms = new System.IO.MemoryStream();
            int buffer = 0, bitsLeft = 0;

            foreach (char c in encoded)
            {
                int val;
                if (c >= 'A' && c <= 'Z') val = c - 'A';
                else if (c >= '2' && c <= '7') val = c - '2' + 26;
                else throw new FormatException($"Invalid Base32 character: {c}");

                buffer = (buffer << 5) | val;
                bitsLeft += 5;
                if (bitsLeft >= 8)
                {
                    bitsLeft -= 8;
                    ms.WriteByte((byte)(buffer >> bitsLeft));
                    buffer &= (1 << bitsLeft) - 1;
                }
            }
            return Encoding.UTF8.GetString(ms.ToArray());
        }

        // ── Binary ──
        public static string BinaryEncode(string input)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(input);
            StringBuilder sb = new StringBuilder();
            for (int j = 0; j < bytes.Length; j++)
            {
                if (j > 0) sb.Append(' ');
                sb.Append(Convert.ToString(bytes[j], 2).PadLeft(8, '0'));
            }
            return sb.ToString();
        }

        public static string BinaryDecode(string input)
        {
            string[] parts = input.Split(new[] { ' ', '\t', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries);
            byte[] bytes = new byte[parts.Length];
            for (int j = 0; j < parts.Length; j++)
            {
                if (parts[j].Length != 8 || !parts[j].All(c => c == '0' || c == '1'))
                    throw new FormatException($"Invalid binary byte: {parts[j]}");
                bytes[j] = Convert.ToByte(parts[j], 2);
            }
            return Encoding.UTF8.GetString(bytes);
        }

        // ── HTML Entity Encoding ──
        public static string HtmlEntityEncode(string input)
        {
            StringBuilder sb = new StringBuilder();
            foreach (char c in input)
            {
                if (c > 127 || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'')
                    sb.Append($"&#{(int)c};");
                else
                    sb.Append(c);
            }
            return sb.ToString();
        }

        public static string HtmlEntityDecode(string input)
        {
            return System.Text.RegularExpressions.Regex.Replace(input, @"&#(\d+);", m =>
            {
                int code = int.Parse(m.Groups[1].Value);
                return ((char)code).ToString();
            }).Replace("&lt;", "<").Replace("&gt;", ">").Replace("&amp;", "&").Replace("&quot;", "\"").Replace("&apos;", "'");
        }
    }
}
