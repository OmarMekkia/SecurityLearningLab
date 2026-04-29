using System;
using System.Windows;
using System.Windows.Controls;
using SecurityLearningLab.Models;
using SecurityLearningLab.Services;

namespace SecurityLearningLab.Views
{
    public partial class EncryptionView : UserControl
    {
        private readonly MainWindow _mainWindow;
        private string _selectedAlgorithm = "AES";
        private bool _keyVisible = false;

        private static readonly System.Collections.Generic.Dictionary<string, AlgorithmInfo> Algorithms = new()
        {
            ["AES"] = new AlgorithmInfo
            {
                Name = "AES-256 (Advanced Encryption Standard)",
                Description = "AES is the gold standard of symmetric encryption, adopted by the U.S. government (NIST) in 2001 to replace DES. It operates on fixed 128-bit blocks and supports key sizes of 128, 192, or 256 bits. AES-256 uses a 256-bit key, providing an astronomical 2²⁵⁶ possible keys.\n\nAES is used everywhere: TLS/HTTPS, Wi-Fi (WPA2/WPA3), disk encryption (BitLocker, FileVault), VPNs, and virtually every modern security protocol. It has no known practical vulnerabilities when used correctly.\n\nIn this implementation, we use AES-256 in CBC (Cipher Block Chaining) mode with PKCS7 padding.",
                Mechanism = "AES operates through multiple rounds of four operations:\n\n1. SubBytes — Each byte is replaced using a substitution table (S-box) derived from the multiplicative inverse in GF(2⁸). This provides non-linearity.\n\n2. ShiftRows — Rows of the 4×4 state matrix are cyclically shifted by different offsets. This provides diffusion across columns.\n\n3. MixColumns — Each column is multiplied by a fixed polynomial in GF(2⁸). This mixes bytes within each column.\n\n4. AddRoundKey — The state is XORed with a subkey derived from the main key via the key schedule.\n\nAES-256 performs 14 rounds of these operations. The key schedule expands the 256-bit key into 15 round keys.\n\nCBC Mode: Each plaintext block is XORed with the previous ciphertext block before encryption, chaining blocks together. The first block uses an Initialization Vector (IV).\n\nKey Derivation: Your password is converted to a 256-bit key using PBKDF2 with SHA-256 and 100,000 iterations, with a random 16-byte salt.",
                InformationLoss = "Encryption is fully reversible WITH the correct key. Without the key, recovering the plaintext is computationally infeasible. The ciphertext reveals NO information about the plaintext (under CPA security). Each encryption produces different ciphertext due to random salt, even for the same plaintext and password.",
                IsDeprecated = false,
                Category = "Encryption"
            },
            ["AES128"] = new AlgorithmInfo
            {
                Name = "AES-128 (Advanced Encryption Standard)",
                Description = "AES-128 uses the same algorithm as AES-256 but with a 128-bit key (2¹²⁸ possible keys ≈ 3.4 × 10³⁸). While this is a smaller key space than AES-256, it is still astronomically large — brute-forcing it would take billions of years with current technology.\n\nAES-128 is actually faster than AES-256 because it uses 10 rounds instead of 14. Many security experts consider AES-128 sufficient for most applications. It is used in:\n• Most HTTPS connections (TLS 1.2/1.3 often defaults to AES-128)\n• SSH connections\n• Many VPN implementations\n\nThe security difference between AES-128 and AES-256 is mostly theoretical — both are considered unbreakable with current (non-quantum) technology.",
                Mechanism = "AES-128 uses the same four core operations as AES-256:\n\n1. SubBytes — S-box substitution for non-linearity\n2. ShiftRows — Row shifting for diffusion\n3. MixColumns — Column mixing for inter-byte diffusion\n4. AddRoundKey — XOR with round subkey\n\nKey differences from AES-256:\n• Key size: 128 bits (vs 256 bits)\n• Rounds: 10 rounds (vs 14 rounds) — making it ~40% faster\n• Key schedule: Expands 128-bit key into 11 round keys (vs 15)\n\nThe fewer rounds mean less computational overhead, which is why AES-128 is preferred when maximum performance is needed and 128-bit security is sufficient.\n\nIn this implementation, we use CBC mode with PKCS7 padding, and PBKDF2 for key derivation.",
                InformationLoss = "Fully reversible with the correct key. The 128-bit key space provides 2¹²⁸ possible combinations. Even checking a trillion keys per second, it would take ~10²⁵ years to brute-force — far longer than the age of the universe.",
                IsDeprecated = false,
                Category = "Encryption"
            },
            ["AESGCM"] = new AlgorithmInfo
            {
                Name = "AES-GCM (Galois/Counter Mode)",
                Description = "AES-GCM is an Authenticated Encryption with Associated Data (AEAD) mode that provides BOTH confidentiality AND integrity/authenticity in a single operation. It combines the Counter (CTR) mode for encryption with Galois field multiplication for authentication.\n\nUnlike AES-CBC, AES-GCM can detect if the ciphertext has been tampered with. If even a single bit is modified, decryption will fail with an authentication error.\n\nAES-GCM is the dominant cipher in modern protocols:\n• TLS 1.3 (mandatory support)\n• IPsec/IKEv2 VPNs\n• SSH (openssh)\n• Google's QUIC/HTTP3 protocol\n• Signal Protocol (messaging)\n\nIt is faster than CBC mode on modern CPUs with AES-NI and CLMUL instruction support.",
                Mechanism = "AES-GCM operates in two parallel stages:\n\n1. Counter Mode (CTR) Encryption:\n   • A 96-bit nonce (number used once) is combined with a 32-bit counter.\n   • AES encrypts the counter values to produce a keystream.\n   • The keystream is XORed with plaintext to produce ciphertext.\n   • Each block uses incrementing counter, enabling parallelization.\n\n2. GHASH Authentication:\n   • Uses Galois field multiplication (GF(2¹²⁸)) to compute an authentication tag.\n   • The tag covers both the ciphertext and optional Associated Data (AAD).\n   • The tag is a 128-bit value appended to the output.\n   • Any modification to ciphertext or AAD causes tag verification to fail.\n\nKey properties:\n• Nonce MUST be unique for each encryption with the same key — reuse breaks security entirely.\n• The 128-bit auth tag provides 128-bit forgery resistance.\n• Encryption and authentication happen in a single pass.\n\nIn this implementation: 96-bit random nonce, 128-bit auth tag, 256-bit key from PBKDF2.",
                InformationLoss = "Fully reversible with the correct key. The authentication tag adds integrity verification — if the ciphertext or tag is modified, decryption will fail rather than producing garbage output. This prevents chosen-ciphertext attacks and detects tampering.",
                IsDeprecated = false,
                Category = "Encryption"
            },
            ["3DES"] = new AlgorithmInfo
            {
                Name = "Triple DES (3DES / TDEA)",
                Description = "Triple DES applies the DES algorithm three times with two or three different keys, providing much stronger security than single DES. It was developed as a quick fix when DES's 56-bit key became breakable.\n\nTriple DES uses the EDE (Encrypt-Decrypt-Encrypt) scheme:\n  Ciphertext = E(K3, D(K2, E(K1, Plaintext)))\n\nWith three 56-bit keys, it provides an effective key strength of 112 bits (not 168, due to meet-in-the-middle attacks). It still uses 64-bit blocks.\n\nTriple DES was widely used in financial systems (ATM networks, EMV chip cards) and older TLS versions.",
                Mechanism = "1. First Pass — Encrypt the plaintext with Key 1 using standard DES.\n2. Second Pass — Decrypt the result with Key 2 using DES decryption.\n3. Third Pass — Encrypt again with Key 3 using standard DES.\n\nThis EDE pattern was chosen for backward compatibility: if K1=K2=K3, Triple DES reduces to single DES.\n\nEach DES operation involves:\n- Initial Permutation (IP) of the 64-bit block\n- 16 rounds of Feistel network operations (expansion, S-box substitution, permutation, XOR with round key)\n- Final Permutation (IP⁻¹)\n\nThe 56-bit keys are derived from 64-bit values (8 bits are parity checks).",
                InformationLoss = "Fully reversible with the correct keys. The EDE structure ensures that decryption simply reverses the process: D(K1, E(K2, D(K3, Ciphertext))).",
                IsDeprecated = true,
                DeprecationReason = "NIST deprecated 3DES in 2023 and will disallow it after 2023. Problems include: (1) 64-bit block size is vulnerable to birthday attacks (Sweet32 attack) after ~2³² blocks, (2) it's 3× slower than AES, (3) AES provides better security with larger 128-bit blocks. Use AES instead.",
                Category = "Encryption"
            },
            ["DES"] = new AlgorithmInfo
            {
                Name = "DES (Data Encryption Standard)",
                Description = "DES was the first widely-adopted symmetric encryption standard, published by NIST in 1977. It uses a 56-bit key to encrypt 64-bit blocks of data through 16 rounds of a Feistel network.\n\nDES was the backbone of encryption for over 20 years, used in banking (ATM PINs), government communications, and early internet security.\n\n⚠ DES IS COMPLETELY BROKEN: In 1998, the EFF built 'Deep Crack,' a $250,000 machine that broke DES in 56 hours. Today, DES can be brute-forced in hours using commodity hardware or cloud computing.",
                Mechanism = "DES uses a 16-round Feistel network:\n\n1. Initial Permutation (IP) — Rearrange the 64 input bits.\n2. Split into two 32-bit halves: L₀ and R₀.\n3. For each round i (1-16):\n   a. Expand R (32→48 bits) using the E-table\n   b. XOR with the 48-bit round subkey\n   c. Pass through 8 S-boxes (6→4 bits each, providing non-linearity)\n   d. Permute the 32-bit result using the P-box\n   e. XOR with L, then swap: L_{i} = R_{i-1}, R_{i} = L_{i-1} ⊕ f(R_{i-1}, K_i)\n4. Final Permutation (IP⁻¹).\n\nThe key schedule generates 16 subkeys (48 bits each) from the 56-bit key by applying shifts and a compression permutation.\n\nThe S-boxes are the most critical component — they provide the non-linearity that makes DES resistant to linear cryptanalysis.",
                InformationLoss = "Fully reversible with the key. The Feistel structure guarantees reversibility: each round can be undone by applying the same function and XOR. Decryption uses the same algorithm with subkeys in reverse order.",
                IsDeprecated = true,
                DeprecationReason = "CRITICALLY BROKEN. The 56-bit key space (2⁵⁶ ≈ 7.2 × 10¹⁶ keys) can be exhaustively searched in hours with modern hardware. DES was officially withdrawn by NIST in 2005. The EFF's Deep Crack machine proved the vulnerability in 1998. NEVER use DES for any real encryption. It is included here only for educational purposes.",
                Category = "Encryption"
            },
            ["RC2"] = new AlgorithmInfo
            {
                Name = "RC2 (Rivest Cipher 2)",
                Description = "RC2 is a variable-key-size block cipher designed by Ron Rivest in 1987 for RSA Security. It operates on 64-bit blocks and supports key sizes from 8 to 1024 bits. RC2 was designed as a 'drop-in' replacement for DES.\n\nRC2 was originally a trade secret, but its algorithm was anonymously posted to the sci.crypt newsgroup in 1996. It was used in early S/MIME email encryption and some SSL implementations.\n\nA unique feature is the 'effective key bits' parameter, which can artificially weaken the key. This was used to comply with U.S. export restrictions on cryptography (limited to 40-bit effective key strength for export).",
                Mechanism = "RC2 is a source-heavy Feistel-like cipher with 18 rounds:\n\n1. Key Expansion — The variable-length key is expanded to 128 bytes using a table-driven algorithm. The 'effective key bits' parameter limits the actual entropy.\n\n2. The 64-bit block is divided into four 16-bit words: R[0], R[1], R[2], R[3].\n\n3. Mixing Rounds (rounds 1-5, 11-16): Each word is updated by adding another word, AND/NOT operations with other words, and adding a subkey.\n\n4. Mashing Rounds (rounds 6, 10): Each word has a subkey value added based on another word's value, providing additional key-dependent mixing.\n\n5. The operations alternate between 'mix' and 'mash' phases:\n   - 5 mix rounds → 1 mash round → 6 mix rounds → 1 mash round → 5 mix rounds.",
                InformationLoss = "Fully reversible with the correct key. The Feistel-like structure with addition/subtraction ensures invertibility.",
                IsDeprecated = true,
                DeprecationReason = "RC2 has multiple known weaknesses: (1) A related-key attack can break it with 2³⁴ chosen plaintexts, (2) The 'effective key bits' feature was designed for government-mandated backdoors, (3) The algorithm was never submitted for public review or standardization, (4) 64-bit block size is vulnerable to birthday attacks. Use AES instead.",
                Category = "Encryption"
            },
            ["XOR"] = new AlgorithmInfo
            {
                Name = "XOR Cipher (Exclusive OR)",
                Description = "The XOR cipher is the simplest possible symmetric cipher. It works by XORing each byte of the plaintext with the corresponding byte of a repeating key. While trivially simple, XOR is the fundamental building block of ALL modern ciphers — AES, ChaCha20, and every stream cipher use XOR at their core.\n\nThe one-time pad (OTP) — the ONLY theoretically unbreakable cipher — is simply XOR with a truly random key as long as the message, used only once.\n\nHowever, XOR with a short repeating key is extremely weak and can be broken with basic frequency analysis and known-plaintext attacks.",
                Mechanism = "1. Take each byte of the plaintext.\n2. XOR it with the corresponding byte of the key (cycling the key if it's shorter than the plaintext).\n\nPlaintext:  01001000 01101001 (\"Hi\")\nKey:        01001011 01001011 (\"KK\")\nCiphertext: 00000011 00100010\n\nXOR truth table: 0⊕0=0, 0⊕1=1, 1⊕0=1, 1⊕1=0\n\nProperty: (A ⊕ K) ⊕ K = A — XORing with the same key twice recovers the original.\n\nThis self-inverse property means encryption and decryption are the SAME operation.\n\nWeakness with short keys: If the key repeats, patterns emerge. Given enough ciphertext, an attacker can determine the key length (Kasiski examination) and then use frequency analysis on each key position.",
                InformationLoss = "Fully reversible — XOR is its own inverse. Applying the same key to the ciphertext perfectly recovers the plaintext. However, with a short repeating key, the ciphertext leaks information about the plaintext structure, making it trivially breakable.",
                IsDeprecated = true,
                DeprecationReason = "XOR with a repeating key is not a real cipher — it's a toy. It can be broken in seconds with frequency analysis, known-plaintext attacks, or crib-dragging. The key can be recovered if ANY portion of the plaintext is known. Only a one-time pad (key as long as message, truly random, never reused) is secure, but that's impractical. Included here purely for educational purposes to understand the XOR operation that underlies all modern ciphers.",
                Category = "Encryption"
            }
        };

        public EncryptionView(MainWindow mainWindow)
        {
            InitializeComponent();
            _mainWindow = mainWindow;
            SelectAlgorithmByTag("AES");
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

        private string GetPassword()
        {
            return _keyVisible ? TxtKeyVisible.Text : PwdKey.Password;
        }

        private void ToggleKeyVisibility(object sender, RoutedEventArgs e)
        {
            _keyVisible = !_keyVisible;
            if (_keyVisible)
            {
                TxtKeyVisible.Text = PwdKey.Password;
                TxtKeyVisible.Visibility = Visibility.Visible;
                PwdKey.Visibility = Visibility.Collapsed;
            }
            else
            {
                PwdKey.Password = TxtKeyVisible.Text;
                PwdKey.Visibility = Visibility.Visible;
                TxtKeyVisible.Visibility = Visibility.Collapsed;
            }
        }

        private void Encrypt_Click(object sender, RoutedEventArgs e)
        {
            ClearError();
            try
            {
                string input = TxtInput.Text;
                string password = GetPassword();
                if (string.IsNullOrEmpty(input)) { ShowError("Please enter plaintext to encrypt."); return; }
                if (string.IsNullOrEmpty(password)) { ShowError("Please enter a secret key / password."); return; }

                TxtOutput.Text = _selectedAlgorithm switch
                {
                    "AES" => EncryptionService.AesEncrypt(input, password),
                    "AES128" => EncryptionService.Aes128Encrypt(input, password),
                    "AESGCM" => EncryptionService.AesGcmEncrypt(input, password),
                    "3DES" => EncryptionService.TripleDesEncrypt(input, password),
                    "DES" => EncryptionService.DesEncrypt(input, password),
                    "RC2" => EncryptionService.Rc2Encrypt(input, password),
                    "XOR" => EncryptionService.XorEncrypt(input, password),
                    _ => "Unknown algorithm"
                };
            }
            catch (Exception ex) { ShowError("Encryption error: " + ex.Message); }
        }

        private void Decrypt_Click(object sender, RoutedEventArgs e)
        {
            ClearError();
            try
            {
                string input = TxtInput.Text;
                string password = GetPassword();
                if (string.IsNullOrEmpty(input)) { ShowError("Please enter ciphertext to decrypt."); return; }
                if (string.IsNullOrEmpty(password)) { ShowError("Please enter the secret key / password used for encryption."); return; }

                TxtOutput.Text = _selectedAlgorithm switch
                {
                    "AES" => EncryptionService.AesDecrypt(input, password),
                    "AES128" => EncryptionService.Aes128Decrypt(input, password),
                    "AESGCM" => EncryptionService.AesGcmDecrypt(input, password),
                    "3DES" => EncryptionService.TripleDesDecrypt(input, password),
                    "DES" => EncryptionService.DesDecrypt(input, password),
                    "RC2" => EncryptionService.Rc2Decrypt(input, password),
                    "XOR" => EncryptionService.XorDecrypt(input, password),
                    _ => "Unknown algorithm"
                };
            }
            catch (Exception ex) { ShowError("Decryption error: " + ex.Message + "\n\nMake sure you're using the same password and algorithm that was used for encryption."); }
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
            PwdKey.Password = "";
            TxtKeyVisible.Text = "";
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
