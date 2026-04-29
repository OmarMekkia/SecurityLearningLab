using System;
using System.Windows;
using System.Windows.Controls;
using SecurityLearningLab.Models;
using SecurityLearningLab.Services;

namespace SecurityLearningLab.Views
{
    public partial class EncodingView : UserControl
    {
        private readonly MainWindow _mainWindow;
        private string _selectedAlgorithm = "Base64";

        private static readonly System.Collections.Generic.Dictionary<string, AlgorithmInfo> Algorithms = new()
        {
            ["Base64"] = new AlgorithmInfo
            {
                Name = "Base64",
                Description = "Base64 is a binary-to-text encoding scheme that represents binary data as an ASCII string. It uses a set of 64 characters: A-Z (26), a-z (26), 0-9 (10), '+' and '/', with '=' used for padding.\n\nIt was designed to carry binary data across channels that only reliably support text content, such as email (MIME) and embedding data in XML/JSON. Base64 is NOT encryption — it provides no security, just format transformation.",
                Mechanism = "1. Take the input bytes and process them in groups of 3 bytes (24 bits).\n2. Split each 24-bit group into four 6-bit values (since 2⁶ = 64 possible values).\n3. Map each 6-bit value to a character in the Base64 alphabet (A-Z, a-z, 0-9, +, /).\n4. If the input length is not divisible by 3, pad the output with '=' characters.\n\nExample: 'Hi' → 01001000 01101001 → 010010 000110 1001XX → SGk=\n\nEvery 3 input bytes become 4 output characters, making the output ~33% larger than the input.",
                InformationLoss = "None — Base64 is fully reversible. Every encoded value can be decoded back to the exact original bytes. No information is lost during the transformation.",
                IsDeprecated = false,
                Category = "Encoding"
            },
            ["URL"] = new AlgorithmInfo
            {
                Name = "URL Encoding (Percent-Encoding)",
                Description = "URL encoding, also known as percent-encoding, is a mechanism for encoding information in a Uniform Resource Identifier (URI). It replaces unsafe or reserved ASCII characters with a '%' followed by two hexadecimal digits representing the character's byte value.\n\nDefined in RFC 3986, it ensures that special characters in URLs (like spaces, &, =, ?) don't interfere with the URL's structure. For example, a space becomes '%20' and '&' becomes '%26'.",
                Mechanism = "1. Identify characters that are not 'unreserved' (A-Z, a-z, 0-9, '-', '_', '.', '~').\n2. Convert each unsafe character to its UTF-8 byte sequence.\n3. Replace each byte with '%' followed by two uppercase hexadecimal digits.\n\nExample: 'Hello World!' → 'Hello%20World%21'\n\nThe unreserved characters are passed through unchanged, keeping the output readable where possible.",
                InformationLoss = "None — URL encoding is fully reversible. The original string can be perfectly reconstructed by replacing each %HH sequence with the corresponding byte.",
                IsDeprecated = false,
                Category = "Encoding"
            },
            ["Hex"] = new AlgorithmInfo
            {
                Name = "Hexadecimal Encoding",
                Description = "Hexadecimal (hex) encoding represents each byte of data as two hexadecimal characters (0-9, A-F). It is the most fundamental binary-to-text encoding and is widely used in programming, debugging, and cryptography to display binary data in a human-readable format.\n\nHex is used everywhere: memory addresses, color codes (#FF5733), MAC addresses (00:1A:2B:3C:4D:5E), and displaying hash values.",
                Mechanism = "1. Take each byte of the input data.\n2. Convert the byte to its two-digit hexadecimal representation.\n3. Optionally separate bytes with spaces or colons for readability.\n\nExample: 'AB' → 41 42 (since A=0x41, B=0x42 in ASCII)\n\nEach byte becomes exactly 2 hex characters, making the output exactly 2× the size of the input (or 3× with space separators).",
                InformationLoss = "None — Hex encoding is a perfect 1:1 mapping. Each byte maps to exactly two hex characters and vice versa. Fully reversible.",
                IsDeprecated = false,
                Category = "Encoding"
            },
            ["Base32"] = new AlgorithmInfo
            {
                Name = "Base32",
                Description = "Base32 encoding represents binary data using a set of 32 characters: A-Z (26 letters) and 2-7 (6 digits). It was standardized in RFC 4648 alongside Base64.\n\nBase32 is used where case-insensitive encoding is needed or where the character set must avoid ambiguous characters (0/O, 1/I/l). Common uses:\n• TOTP/HOTP secret keys (Google Authenticator, Authy)\n• Onion addresses in Tor (.onion domains)\n• File system-safe identifiers\n• Zooko's triangle naming systems",
                Mechanism = "1. Take the input bytes and process them in groups of 5 bytes (40 bits).\n2. Split each 40-bit group into eight 5-bit values (since 2⁵ = 32 possible values).\n3. Map each 5-bit value to a character in the Base32 alphabet (A-Z, 2-7).\n4. If the input length is not divisible by 5, pad the output with '=' characters.\n\nExample: 'Hi' → 01001000 01101001 → 01001 00001 10100 1XXXX → JBSQ====\n\nEvery 5 input bytes become 8 output characters, making the output 60% larger than the input (vs Base64's 33%).",
                InformationLoss = "None — Base32 is fully reversible. Each encoded value decodes back to the exact original bytes. The only trade-off vs Base64 is a 60% size increase instead of 33%.",
                IsDeprecated = false,
                Category = "Encoding"
            },
            ["Binary"] = new AlgorithmInfo
            {
                Name = "Binary Encoding",
                Description = "Binary encoding represents each byte of data as eight binary digits (0s and 1s). It is the most fundamental representation of data — every computer ultimately stores and processes information as binary.\n\nBinary is the language of CPUs, memory, and digital circuits. Understanding binary is essential for:\n• Low-level programming and debugging\n• Network protocols and packet analysis\n• Understanding how encryption and hashing operate at the bit level\n• Computer architecture and digital logic",
                Mechanism = "1. Take each byte of the input data (each character in UTF-8).\n2. Convert the byte value to its 8-digit binary representation.\n3. Pad with leading zeros to ensure each byte is exactly 8 bits.\n4. Separate bytes with spaces for readability.\n\nExample: 'A' → ASCII 65 → 01000001\n         'AB' → 01000001 01000010\n\nEach byte becomes exactly 8 binary digits, making the output 8× the size of the input (or 9× with spaces).",
                InformationLoss = "None — Binary is the most direct representation of data. Every bit pattern maps to exactly one byte value and vice versa. It is a perfect 1:1 bijection.",
                IsDeprecated = false,
                Category = "Encoding"
            },
            ["HTML"] = new AlgorithmInfo
            {
                Name = "HTML Entity Encoding",
                Description = "HTML entity encoding converts special characters into HTML entity references (like &#60; for '<'). This prevents browsers from interpreting user input as HTML/JavaScript code.\n\nHTML entity encoding is critical for web security — it is the primary defense against Cross-Site Scripting (XSS) attacks. Characters like <, >, &, and \" are replaced with their numeric entity equivalents.\n\nDefined in the HTML specification, entities can be named (&lt;) or numeric (&#60; or &#x3C;).",
                Mechanism = "1. Scan each character of the input string.\n2. If the character is a reserved HTML character (<, >, &, \", ') or a non-ASCII character (code > 127), replace it with its numeric entity: &#<decimal_code>;\n3. All other characters pass through unchanged. safe ASCII letters, digits, and common punctuation are left as-is.\n\nExample: '<script>alert(1)</script>' → '&#60;script&#62;alert(1)&#60;/script&#62;'\n\nThis prevents the browser from interpreting the text as HTML tags or JavaScript code.",
                InformationLoss = "None — HTML entity encoding is fully reversible. Each entity maps to exactly one character. Browsers automatically decode entities when rendering HTML.",
                IsDeprecated = false,
                Category = "Encoding"
            },
            ["UU"] = new AlgorithmInfo
            {
                Name = "UUEncoding",
                Description = "UUEncoding (Unix-to-Unix encoding) is one of the oldest binary-to-text encoding methods, developed in 1980 by Mary Ann Horton for transferring binary files between Unix systems via UUCP (Unix-to-Unix Copy Protocol) and early email systems.\n\nIt predates MIME and Base64. Files encoded with UUEncoding start with 'begin' and end with 'end', with the file permissions and name on the begin line.",
                Mechanism = "1. Process input in groups of 3 bytes (like Base64).\n2. Split each 24-bit group into four 6-bit values.\n3. Add 32 to each 6-bit value to shift it into the printable ASCII range (space=32 to '_'=95).\n4. Each line starts with a length character (number of original bytes + 32).\n5. Lines are limited to 45 original bytes (60 encoded characters).\n6. The file is wrapped with 'begin <mode> <filename>' and 'end' lines.\n\nExample line: 'M' at start means 45 bytes follow (45+32=77='M').",
                InformationLoss = "None — UUEncoding is fully reversible. However, some implementations handle edge cases differently, leading to potential compatibility issues.",
                IsDeprecated = true,
                DeprecationReason = "Superseded by Base64/MIME in the 1990s. UUEncoding has inconsistent implementations across platforms, no formal standard (just convention), and is incompatible with modern email systems. Base64 is universally preferred.",
                Category = "Encoding"
            },
            ["ASCII85"] = new AlgorithmInfo
            {
                Name = "ASCII85 (Base85)",
                Description = "ASCII85 (also called Base85) is a binary-to-text encoding that is more space-efficient than Base64. It encodes 4 bytes into 5 characters (80% overhead) compared to Base64's 3 bytes into 4 characters (33% overhead).\n\nDeveloped by Paul E. Rutter for the btoa utility, it was later adopted by Adobe for PostScript and PDF files. The encoded data is typically wrapped between '<~' and '~>' delimiters.",
                Mechanism = "1. Take 4 input bytes and interpret them as a big-endian 32-bit unsigned integer.\n2. Repeatedly divide by 85 and take the remainder (5 times, since 85⁵ > 2³²).\n3. Add 33 ('!') to each remainder to map to printable ASCII characters '!' (33) through 'u' (117).\n4. Special case: four zero bytes are encoded as 'z' (single character) for compression.\n5. The result is wrapped in '<~' ... '~>' delimiters.\n\nExample: 4 bytes → 32-bit integer → base-85 digits → ASCII characters\n\nEfficiency: 4 bytes → 5 chars = 25% overhead (vs Base64's 33%).",
                InformationLoss = "None — ASCII85 is fully reversible. The encoding is a mathematical bijection between 4-byte groups and 5-character groups.",
                IsDeprecated = true,
                DeprecationReason = "While not insecure, ASCII85 never gained widespread adoption outside of PostScript/PDF. Base64 became the universal standard due to broader tooling support, MIME standardization, and simpler implementation. ASCII85 is rarely used in modern applications.",
                Category = "Encoding"
            }
        };

        public EncodingView(MainWindow mainWindow)
        {
            InitializeComponent();
            _mainWindow = mainWindow;
            SelectAlgorithmByTag("Base64");
        }

        private void Back_Click(object sender, RoutedEventArgs e)
        {
            _mainWindow.ShowHome();
        }

        private void SelectAlgorithm(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is string tag)
                SelectAlgorithmByTag(tag);
        }

        private void SelectAlgorithmByTag(string tag)
        {
            _selectedAlgorithm = tag;
            if (!Algorithms.TryGetValue(tag, out var info)) return;

            TxtAlgoName.Text = info.Name;
            TxtDescription.Text = info.Description;
            TxtMechanism.Text = info.Mechanism;
            TxtInfoLoss.Text = info.InformationLoss;

            if (info.IsDeprecated)
            {
                DeprecatedBadge.Visibility = Visibility.Visible;
                TxtDeprecated.Text = "⚠ DEPRECATED — " + info.DeprecationReason;
            }
            else
            {
                DeprecatedBadge.Visibility = Visibility.Collapsed;
            }

            ClearError();
        }

        private void Encode_Click(object sender, RoutedEventArgs e)
        {
            ClearError();
            try
            {
                string input = TxtInput.Text;
                if (string.IsNullOrEmpty(input)) { ShowError("Please enter some text to encode."); return; }

                TxtOutput.Text = _selectedAlgorithm switch
                {
                    "Base64" => EncodingService.Base64Encode(input),
                    "URL" => EncodingService.UrlEncode(input),
                    "Hex" => EncodingService.HexEncode(input),
                    "UU" => EncodingService.UUEncode(input),
                    "Base32" => EncodingService.Base32Encode(input),
                    "Binary" => EncodingService.BinaryEncode(input),
                    "HTML" => EncodingService.HtmlEntityEncode(input),
                    "ASCII85" => EncodingService.Ascii85Encode(input),
                    _ => "Unknown algorithm"
                };
            }
            catch (Exception ex) { ShowError("Encoding error: " + ex.Message); }
        }

        private void Decode_Click(object sender, RoutedEventArgs e)
        {
            ClearError();
            try
            {
                string input = TxtInput.Text;
                if (string.IsNullOrEmpty(input)) { ShowError("Please enter encoded text to decode."); return; }

                TxtOutput.Text = _selectedAlgorithm switch
                {
                    "Base64" => EncodingService.Base64Decode(input),
                    "Base32" => EncodingService.Base32Decode(input),
                    "URL" => EncodingService.UrlDecode(input),
                    "Hex" => EncodingService.HexDecode(input),
                    "Binary" => EncodingService.BinaryDecode(input),
                    "HTML" => EncodingService.HtmlEntityDecode(input),
                    "UU" => EncodingService.UUDecode(input),
                    "ASCII85" => EncodingService.Ascii85Decode(input),
                    _ => "Unknown algorithm"
                };
            }
            catch (Exception ex) { ShowError("Decoding error: " + ex.Message); }
        }

        private void Copy_Click(object sender, RoutedEventArgs e)
        {
            if (!string.IsNullOrEmpty(TxtOutput.Text))
                Clipboard.SetText(TxtOutput.Text);
        }

        private void Swap_Click(object sender, RoutedEventArgs e)
        {
            (TxtInput.Text, TxtOutput.Text) = (TxtOutput.Text, TxtInput.Text);
        }

        private void Clear_Click(object sender, RoutedEventArgs e)
        {
            TxtInput.Text = "";
            TxtOutput.Text = "";
            ClearError();
        }

        private void ShowError(string msg)
        {
            TxtError.Text = msg;
            TxtError.Visibility = Visibility.Visible;
        }

        private void ClearError()
        {
            TxtError.Visibility = Visibility.Collapsed;
        }
    }
}
