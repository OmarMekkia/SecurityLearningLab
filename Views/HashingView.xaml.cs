using System;
using System.Windows;
using System.Windows.Controls;
using SecurityLearningLab.Models;
using SecurityLearningLab.Services;

namespace SecurityLearningLab.Views
{
    public partial class HashingView : UserControl
    {
        private readonly MainWindow _mainWindow;
        private string _selectedAlgorithm = "SHA256";

        private static readonly System.Collections.Generic.Dictionary<string, AlgorithmInfo> Algorithms = new()
        {
            ["SHA256"] = new AlgorithmInfo
            {
                Name = "SHA-256 (Secure Hash Algorithm 256-bit)",
                Description = "SHA-256 is part of the SHA-2 family designed by the NSA and published by NIST in 2001. It produces a 256-bit (32-byte) hash value, typically rendered as a 64-character hexadecimal string.\n\nSHA-256 is one of the most widely used hash functions in the world:\n• Bitcoin mining and blockchain validation\n• TLS/SSL certificate signing\n• Digital signatures (code signing, documents)\n• Password hashing (as a building block for bcrypt, PBKDF2)\n• File integrity verification (checksums)\n\nNo practical collision has ever been found for SHA-256. The theoretical collision resistance is 2¹²⁸ operations.",
                Mechanism = "SHA-256 processes data in 512-bit (64-byte) blocks:\n\n1. Padding — The message is padded to a multiple of 512 bits. A '1' bit is appended, followed by zeros, then the original message length as a 64-bit value.\n\n2. Initialization — Eight 32-bit hash values (H0-H7) are initialized to the fractional parts of the square roots of the first 8 primes.\n\n3. For each 512-bit block:\n   a. Create 64 words (W0-W63) by expanding the 16 message words using σ₀ and σ₁ functions.\n   b. Initialize working variables a-h from current hash values.\n   c. Execute 64 rounds, each involving:\n      • Ch(e,f,g) = (e AND f) XOR (NOT e AND g) — Choice function\n      • Ma(a,b,c) = (a AND b) XOR (a AND c) XOR (b AND c) — Majority function\n      • Σ₀(a) and Σ₁(e) — Rotation-based mixing functions\n      • Addition with round constants (fractional parts of cube roots of first 64 primes)\n   d. Add working variables to hash values.\n\n4. The final hash is H0||H1||H2||H3||H4||H5||H6||H7 (256 bits).",
                InformationLoss = "SHA-256 maps inputs of ANY size to a fixed 256-bit output. Since there are infinitely many possible inputs but only 2²⁵⁶ possible outputs, information loss is guaranteed by the pigeonhole principle.\n\nSpecifically:\n• A 1 KB file (8,192 bits) is compressed to 256 bits — losing 97% of the information.\n• A 1 MB file (8,388,608 bits) is compressed to 256 bits — losing 99.997% of the information.\n• Even a 33-byte input (264 bits) loses 8 bits of information.\n\nThe compression function is designed so that this loss is uniformly distributed and unpredictable. Changing a single bit in the input changes ~50% of the output bits (avalanche effect). This makes it impossible to work backward from the hash to the input.",
                IsDeprecated = false,
                Category = "Hashing"
            },
            ["SHA512"] = new AlgorithmInfo
            {
                Name = "SHA-512 (Secure Hash Algorithm 512-bit)",
                Description = "SHA-512 is the strongest member of the SHA-2 family, producing a 512-bit (64-byte) hash value rendered as 128 hexadecimal characters. It uses 64-bit words internally (vs SHA-256's 32-bit words), making it faster on 64-bit processors.\n\nSHA-512 provides:\n• 256-bit collision resistance (need ~2²⁵⁶ operations to find a collision)\n• 512-bit preimage resistance (need ~2⁵¹² operations to find an input for a given hash)\n\nUsed when maximum security margins are needed: government classified systems, high-security certificates, and long-term digital signatures.",
                Mechanism = "SHA-512 follows the same Merkle–Damgård structure as SHA-256 but with larger parameters:\n\n1. Processes data in 1024-bit (128-byte) blocks instead of 512-bit.\n2. Uses 64-bit words throughout instead of 32-bit.\n3. Initial hash values are derived from the square roots of the first 8 primes (different from SHA-256).\n4. Runs 80 rounds per block instead of 64.\n5. Uses different rotation amounts in Σ and σ functions.\n6. Round constants are derived from the cube roots of the first 80 primes.\n\nEach round involves the same Ch, Ma, Σ₀, Σ₁ operations but on 64-bit values. The larger internal state provides bigger security margins.",
                InformationLoss = "Same principle as SHA-256 but more extreme — ALL inputs map to exactly 512 bits. A 1 GB file (8+ billion bits) produces the same 512-bit output as a 1 byte file.\n\nThe information is destroyed through:\n• Modular addition (non-invertible when multiple values are summed)\n• Compression of 1024-bit blocks into 512-bit state\n• Iterative overwriting of working variables across 80 rounds\n• The avalanche effect ensures uniform information distribution\n\nEven an \"empty\" input produces a specific hash — the hash of nothing is always: cf83e1357eeefc...  This fixed mapping means the function is deterministic but irreversible.",
                IsDeprecated = false,
                Category = "Hashing"
            },
            ["HMAC"] = new AlgorithmInfo
            {
                Name = "HMAC-SHA256 (Hash-Based Message Authentication Code)",
                Description = "HMAC is not a hash function alone — it's a construction that combines a cryptographic hash (SHA-256) with a secret key to produce a Message Authentication Code (MAC). It provides both data integrity AND authentication.\n\nDefined in RFC 2104, HMAC is used for:\n• API authentication (AWS Signature V4, many REST APIs)\n• Message integrity in TLS/SSL\n• JWT (JSON Web Token) signing (HS256 algorithm)\n• Session token generation\n• Webhook signature verification\n\nHMAC is secure even if the underlying hash has certain weaknesses (like length extension attacks that affect plain SHA-256).",
                Mechanism = "HMAC uses a nested hash construction:\n\n   HMAC(K, M) = H((K' ⊕ opad) || H((K' ⊕ ipad) || M))\n\nWhere:\n• K' = key padded/hashed to the hash's block size (64 bytes for SHA-256)\n• ipad = 0x36 repeated to fill the block (inner padding)\n• opad = 0x5C repeated to fill the block (outer padding)\n• || = concatenation\n• ⊕ = XOR\n\nStep-by-step:\n1. If key > block size, hash it first: K' = SHA-256(K)\n2. If key < block size, pad with zeros to 64 bytes\n3. Inner hash: compute SHA-256((K' XOR ipad) + message)\n4. Outer hash: compute SHA-256((K' XOR opad) + inner_hash)\n\nThe two-layer design prevents length extension attacks and ensures that the key influences every bit of the output.\n\nThe same input with different keys produces completely different HMACs. Without knowing the key, an attacker cannot forge a valid HMAC.",
                InformationLoss = "Like SHA-256, the output is always 256 bits regardless of input size. The key adds an authentication dimension — the hash cannot be verified without the key.\n\nInformation is lost through the same SHA-256 compression process, but the secret key means even if an attacker knows the input, they cannot compute the correct HMAC without the key. The key itself is also compressed into the hash, so it cannot be recovered from the output.",
                IsDeprecated = false,
                Category = "Hashing"
            },
            ["MD5"] = new AlgorithmInfo
            {
                Name = "MD5 (Message Digest Algorithm 5)",
                Description = "MD5 was designed by Ronald Rivest in 1991 as an improvement over MD4. It produces a 128-bit (16-byte) hash value, typically expressed as a 32-character hexadecimal string.\n\nMD5 was once the most popular hash function, used for:\n• SSL/TLS certificates (now forbidden)\n• Software download verification (still seen, but unwise)\n• Password storage (extremely dangerous)\n• Digital signatures (now invalid)\n\n⚠ MD5 IS CRYPTOGRAPHICALLY BROKEN:\n• 2004: Xiaoyun Wang demonstrated the first practical collision\n• 2008: Researchers created a rogue CA certificate using MD5 collisions\n• 2012: The Flame malware used an MD5 collision to forge Windows Update signatures\n• Collisions can now be generated in seconds on a laptop",
                Mechanism = "MD5 processes data in 512-bit blocks through 4 rounds of 16 operations each (64 total):\n\n1. Padding — Identical to SHA-256's padding scheme.\n\n2. Initialization — Four 32-bit values (A, B, C, D) are set to fixed constants.\n\n3. For each 512-bit block, execute 64 operations in 4 rounds:\n   Round 1 (steps 0-15):  F(B,C,D) = (B AND C) OR (NOT B AND D)\n   Round 2 (steps 16-31): G(B,C,D) = (B AND D) OR (C AND NOT D)\n   Round 3 (steps 32-47): H(B,C,D) = B XOR C XOR D\n   Round 4 (steps 48-63): I(B,C,D) = C XOR (B OR NOT D)\n\n   Each step: A = B + LeftRotate(A + F(B,C,D) + M[k] + T[i], s)\n   where M[k] is a message word and T[i] is a sine-derived constant.\n\n4. Add results to running hash values.\n\nThe weakness: Only 128 bits of state and relatively simple operations make differential cryptanalysis feasible.",
                InformationLoss = "MD5 compresses all inputs to 128 bits. With only 2¹²⁸ possible outputs, the collision space is small enough that:\n• Birthday attack: Only ~2⁶⁴ operations to find ANY collision (achievable in practice)\n• Chosen-prefix attacks: The attacker can create two different files with the same MD5 hash\n\nThe information loss is so severe (and structurally weak) that the function fails its primary purpose — two different inputs can be crafted to produce the same hash, making it useless for integrity verification against malicious modifications.",
                IsDeprecated = true,
                DeprecationReason = "BROKEN — Practical collision attacks exist since 2004. Collisions can be generated in seconds. Has been exploited in real attacks (Flame malware, rogue CA certificates). NIST, IETF, and all security organizations recommend against using MD5 for any security purpose. Only acceptable use: non-security checksums for accidental data corruption.",
                Category = "Hashing"
            },
            ["SHA1"] = new AlgorithmInfo
            {
                Name = "SHA-1 (Secure Hash Algorithm 1)",
                Description = "SHA-1 was designed by the NSA and published by NIST in 1995 as an improvement over SHA-0. It produces a 160-bit (20-byte) hash value, rendered as a 40-character hexadecimal string.\n\nSHA-1 was extremely widely deployed:\n• Git version control (still uses SHA-1 for commit hashes)\n• TLS/SSL certificates (deprecated since 2017)\n• Code signing\n• PGP/GPG signatures\n\n⚠ SHA-1 IS BROKEN:\n• 2017: Google's SHAttered attack produced the first real SHA-1 collision (two different PDFs with the same SHA-1 hash), requiring 2⁶³ computations (~$110,000 in cloud computing)\n• 2020: A chosen-prefix collision attack reduced the cost further\n• Major browsers stopped accepting SHA-1 certificates in 2017",
                Mechanism = "SHA-1 processes data in 512-bit blocks through 80 rounds:\n\n1. Padding — Same as MD5/SHA-256: append 1 bit, pad to 448 mod 512, append 64-bit length.\n\n2. Initialization — Five 32-bit values (H0-H4) set to fixed constants.\n\n3. Message Schedule — Expand 16 message words to 80 words: W[t] = LeftRotate(W[t-3] XOR W[t-8] XOR W[t-14] XOR W[t-16], 1)\n\n4. Execute 80 rounds in 4 groups:\n   Rounds 0-19:  f = (B AND C) OR (NOT B AND D),         K = 0x5A827999\n   Rounds 20-39: f = B XOR C XOR D,                      K = 0x6ED9EBA1\n   Rounds 40-59: f = (B AND C) OR (B AND D) OR (C AND D), K = 0x8F1BBCDC\n   Rounds 60-79: f = B XOR C XOR D,                      K = 0xCA62C1D6\n\n   Each round: T = LeftRotate(A,5) + f(B,C,D) + E + K + W[t]\n               E=D, D=C, C=LeftRotate(B,30), B=A, A=T\n\n5. Add round results to H0-H4.\n\nThe vulnerability: The message schedule's simple XOR + rotate expansion doesn't provide enough diffusion, enabling differential path attacks.",
                InformationLoss = "SHA-1 compresses to 160 bits. The collision resistance is only ~2⁸⁰ (birthday bound), and the SHAttered attack showed it can be done in ~2⁶³ operations.\n\nInformation is lost through:\n• 512-bit blocks compressed into 160-bit state (3.2:1 compression ratio per block)\n• Non-invertible modular additions and rotations\n• The iterative chaining means early input bits influence later state in ways that cannot be separated\n\nThe key weakness vs SHA-256: smaller state (160 vs 256 bits) means less room for information dispersion, making differential path attacks feasible.",
                IsDeprecated = true,
                DeprecationReason = "BROKEN — Google demonstrated a practical collision in 2017 (SHAttered). All major browsers rejected SHA-1 certificates starting 2017. NIST deprecated SHA-1 for digital signatures. Git is transitioning to SHA-256. Microsoft, Google, and Mozilla all ban SHA-1 in certificates. The attack cost continues to decrease with Moore's law and cloud computing.",
                Category = "Hashing"
            },
            ["SHA384"] = new AlgorithmInfo
            {
                Name = "SHA-384 (Secure Hash Algorithm 384-bit)",
                Description = "SHA-384 is a truncated variant of SHA-512, part of the SHA-2 family published by NIST. It produces a 384-bit (48-byte) hash value rendered as 96 hexadecimal characters.\n\nSHA-384 uses the same algorithm as SHA-512 but with different initial hash values and truncates the final output to 384 bits. This provides:\n• 192-bit collision resistance\n• 384-bit preimage resistance\n\nCommonly used in:\n• TLS 1.2 and 1.3 cipher suites\n• Government and military systems (NSA Suite B)\n• ECDSA signatures with P-384 curves\n• When 256-bit security margins are desired but SHA-512 output is too long",
                Mechanism = "SHA-384 is identical to SHA-512 internally with two differences:\n\n1. Different Initial Values — The eight 64-bit initial hash values (H0-H7) are derived from the fractional parts of the square roots of the 9th through 16th primes, instead of the first 8 primes.\n\n2. Truncation — After processing all blocks through the same 80-round compression function as SHA-512, the final 512-bit hash is truncated: only H0 through H5 are output (384 bits), discarding H6 and H7.\n\nThis design means:\n• Same computational cost as SHA-512\n• Different initial values prevent length-extension attacks that would work if you simply truncated SHA-512\n• The truncation provides domain separation — SHA-384 and SHA-512 will never produce related outputs for the same input",
                InformationLoss = "SHA-384 compresses all inputs to 384 bits, with an additional 128 bits discarded from the internal 512-bit state during truncation.\n\nThe double compression:\n• First, arbitrary-length input → 512-bit internal state (same as SHA-512)\n• Then, 512-bit state → 384-bit output (truncation)\n\nThis extra truncation actually improves security by hiding 128 bits of internal state from attackers, making length-extension attacks infeasible. The trade-off is that slightly more information is lost compared to SHA-512, but the collision resistance (2¹⁹²) remains far beyond practical attack capabilities.",
                IsDeprecated = false,
                Category = "Hashing"
            },
            ["HMAC512"] = new AlgorithmInfo
            {
                Name = "HMAC-SHA512 (Hash-based Message Authentication Code with SHA-512)",
                Description = "HMAC-SHA512 combines a secret key with SHA-512 to produce a keyed hash for message authentication. It provides both integrity verification and authenticity — only someone with the secret key can produce or verify the correct HMAC.\n\nHMAC-SHA512 provides:\n• 256-bit security against forgery attacks\n• Resistance to length-extension attacks (unlike raw SHA-512)\n• Proven security reduction: HMAC is secure if the underlying hash is a PRF\n\nWidely used in:\n• JWT (JSON Web Tokens) with HS512 algorithm\n• API authentication (AWS Signature V4 uses HMAC-SHA256, but HMAC-SHA512 is common for higher security)\n• Key derivation functions (HKDF-SHA512)\n• Secure cookie signing and session tokens",
                Mechanism = "HMAC-SHA512 uses the standard HMAC construction (RFC 2104) with SHA-512:\n\n1. Key Preparation:\n   • If key > 128 bytes (SHA-512 block size): key = SHA-512(key)\n   • If key < 128 bytes: pad with zeros to 128 bytes\n\n2. Two-Pass Hashing:\n   • Inner hash: SHA-512((key XOR ipad) || message)\n     where ipad = 0x36 repeated 128 times\n   • Outer hash: SHA-512((key XOR opad) || inner_hash)\n     where opad = 0x5C repeated 128 times\n\n3. Output: The 512-bit result of the outer hash.\n\nThe double hashing with different paddings (ipad/opad) ensures that:\n• The key material is mixed differently in each pass\n• Even if the inner hash has weaknesses, the outer hash provides additional protection\n• The construction is provably secure under standard assumptions",
                InformationLoss = "HMAC-SHA512 loses information in the same way as SHA-512 (mapping arbitrary input to 512 bits), but adds key-dependent transformation:\n\n• The secret key creates a unique 'lens' through which the input is viewed\n• Two users with different keys will get completely different outputs for the same message\n• Without the key, the output appears completely random — you cannot even verify if a message matches a given HMAC\n\nThe information loss is intentional and serves authentication: the hash proves the sender knew the key, while the one-way property ensures the key cannot be recovered from the HMAC output.",
                IsDeprecated = false,
                Category = "Hashing"
            },
            ["CRC32"] = new AlgorithmInfo
            {
                Name = "CRC32 (Cyclic Redundancy Check 32-bit)",
                Description = "CRC32 is a non-cryptographic hash function that produces a 32-bit (4-byte) checksum. It was designed for error detection in digital networks and storage devices, NOT for security purposes.\n\nCRC32 is used in:\n• ZIP, GZIP, PNG file formats\n• Ethernet frame check sequences\n• SATA/USB error detection\n• MPEG-2 transport streams\n\n⚠ CRC32 IS NOT CRYPTOGRAPHICALLY SECURE:\n• It is trivially easy to create collisions\n• It is trivially easy to modify data while preserving the CRC32 value\n• It provides ZERO protection against intentional tampering\n• Only detects accidental data corruption",
                Mechanism = "CRC32 treats the input as a long polynomial over GF(2) (binary field) and computes the remainder of polynomial division:\n\n1. Initialize a 32-bit register to 0xFFFFFFFF.\n\n2. For each byte of input:\n   a. XOR the byte with the lowest 8 bits of the register\n   b. For each of the 8 bits:\n      • If the lowest bit is 1: right-shift register and XOR with the generator polynomial 0xEDB88320 (reversed representation of CRC-32 polynomial)\n      • If the lowest bit is 0: just right-shift the register\n\n3. Final XOR: Invert all bits of the register (XOR with 0xFFFFFFFF).\n\nThe generator polynomial x³² + x²⁶ + x²³ + x²² + x¹⁶ + x¹² + x¹¹ + x¹⁰ + x⁸ + x⁷ + x⁵ + x⁴ + x² + x + 1 was chosen for optimal error detection of burst errors up to 32 bits.\n\nIn practice, a 256-entry lookup table is used to process one byte at a time instead of one bit at a time.",
                InformationLoss = "CRC32 compresses all inputs to just 32 bits (4 billion possible values). This means:\n\n• Any file larger than 4 bytes is guaranteed to have collisions\n• On average, 1 in every 2³² (~4.3 billion) random inputs will share the same CRC32\n• Unlike cryptographic hashes, CRC32 collisions can be CONSTRUCTED trivially\n\nThe information loss is purely mathematical (polynomial remainder), with no cryptographic mixing. An attacker can:\n• Append 4 bytes to any message to produce any desired CRC32 value\n• Find collisions in constant time (not requiring brute force)\n• Reverse-engineer the input structure from the CRC32 value\n\nCRC32 is a linear function, meaning CRC32(A XOR B) = CRC32(A) XOR CRC32(B). This linearity is fatal for security but excellent for error detection.",
                IsDeprecated = true,
                DeprecationReason = "NOT CRYPTOGRAPHIC — CRC32 was never designed for security. It is a linear function, making collisions trivially constructible. Any attacker can modify data while preserving the CRC32 value. It provides zero protection against intentional tampering. Use SHA-256 or HMAC for any security-sensitive integrity checking. CRC32 is only appropriate for detecting accidental transmission or storage errors.",
                Category = "Hashing"
            }
        };

        public HashingView(MainWindow mainWindow)
        {
            InitializeComponent();
            _mainWindow = mainWindow;
            SelectAlgorithmByTag("SHA256");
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

            HmacKeyPanel.Visibility = (tag == "HMAC" || tag == "HMAC512") ? Visibility.Visible : Visibility.Collapsed;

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

        private void Hash_Click(object sender, RoutedEventArgs e)
        {
            ClearError();
            try
            {
                string input = TxtInput.Text;
                if (string.IsNullOrEmpty(input)) { ShowError("Please enter some text to hash."); return; }

                if ((_selectedAlgorithm == "HMAC" || _selectedAlgorithm == "HMAC512") && string.IsNullOrEmpty(TxtHmacKey.Text))
                {
                    ShowError("Please enter a secret key for HMAC.");
                    return;
                }

                string hash = _selectedAlgorithm switch
                {
                    "SHA256" => HashingService.ComputeSha256(input),
                    "SHA384" => HashingService.ComputeSha384(input),
                    "SHA512" => HashingService.ComputeSha512(input),
                    "HMAC" => HashingService.ComputeHmacSha256(input, TxtHmacKey.Text),
                    "HMAC512" => HashingService.ComputeHmacSha512(input, TxtHmacKey.Text),
                    "MD5" => HashingService.ComputeMd5(input),
                    "SHA1" => HashingService.ComputeSha1(input),
                    "CRC32" => HashingService.ComputeCrc32(input),
                    _ => "Unknown algorithm"
                };

                TxtOutput.Text = hash;
                TxtHashLength.Text = $"{hash.Length} hex chars ({hash.Length * 4} bits)";
                TxtInputLength.Text = $"{input.Length} chars ({System.Text.Encoding.UTF8.GetByteCount(input)} bytes)";
            }
            catch (Exception ex) { ShowError("Hashing error: " + ex.Message); }
        }

        private void Copy_Click(object sender, RoutedEventArgs e)
        {
            if (!string.IsNullOrEmpty(TxtOutput.Text))
                Clipboard.SetText(TxtOutput.Text);
        }

        private void Clear_Click(object sender, RoutedEventArgs e)
        {
            TxtInput.Text = "";
            TxtOutput.Text = "";
            TxtHmacKey.Text = "";
            TxtHashLength.Text = "";
            TxtInputLength.Text = "";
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
