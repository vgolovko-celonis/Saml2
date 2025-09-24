using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using System;
using System.Security.Cryptography;

namespace Sustainsys.Saml2.Internal
{
    /// <summary>
    /// Class Aes128Gcm.
    /// Implements the <see cref="SymmetricAlgorithm" />
    /// </summary>
    /// <seealso cref="SymmetricAlgorithm" />
    internal class Aes128Gcm : SymmetricAlgorithm
    {
        #region Constants

        internal const int AES_128_KEY_BITS = 128;
        internal const int AES_128_KEY_BYTES = AES_128_KEY_BITS / 8;
        internal const int AES_GCM_MAC_BITS = AES_GCM_MAC_BYTES * 8;
        internal const int AES_GCM_MAC_BYTES = 16;
        internal const int CIPHER_MODE_GCM = 6;
        internal const int GCM_NONCE_BITS = GCM_NONCE_BYTES * 8;
        internal const int GCM_NONCE_BYTES = 12;

        #endregion Constants

        #region Nested Types

        /// <summary>
        /// Class Transform. This class cannot be inherited.
        /// Implements the <see cref="ICryptoTransform" />
        /// </summary>
        /// <seealso cref="ICryptoTransform" />
        private sealed class Transform : ICryptoTransform
        {
            #region Constructors

            /// <summary>
            /// Initializes a new instance of the <see cref="Transform"/> class.
            /// </summary>
            /// <param name="cipher">The cipher.</param>
            public Transform(IBufferedCipher cipher)
            {
                _cipher = cipher;
            }

            #endregion Constructors

            #region Fields

            private readonly IBufferedCipher _cipher;

            #endregion Fields

            #region Properties

            /// <summary>
            /// Gets a value indicating whether the current transform can be reused.
            /// </summary>
            /// <value><c>true</c> if this instance can reuse transform; otherwise, <c>false</c>.</value>
            public bool CanReuseTransform => false;

            /// <summary>
            /// Gets a value indicating whether multiple blocks can be transformed.
            /// </summary>
            /// <value><c>true</c> if this instance can transform multiple blocks; otherwise, <c>false</c>.</value>
            public bool CanTransformMultipleBlocks => false;

            /// <summary>
            /// Gets the input block size.
            /// </summary>
            /// <value>The size of the input block.</value>
            public int InputBlockSize => _cipher.GetBlockSize();

            /// <summary>
            /// Gets the output block size.
            /// </summary>
            /// <value>The size of the output block.</value>
            public int OutputBlockSize => _cipher.GetBlockSize();

            #endregion Properties

            #region Methods

            #region Public Methods

            /// <summary>
            /// Performs application-defined tasks associated with freeing, releasing, or resetting unmanaged resources.
            /// </summary>
            public void Dispose()
            {
                // nothing to do
            }

            /// <summary>
            /// Transforms the specified region of the input byte array and copies the resulting transform to the specified region of the output byte array.
            /// </summary>
            /// <param name="inputBuffer">The input for which to compute the transform.</param>
            /// <param name="inputOffset">The offset into the input byte array from which to begin using data.</param>
            /// <param name="inputCount">The number of bytes in the input byte array to use as data.</param>
            /// <param name="outputBuffer">The output to which to write the transform.</param>
            /// <param name="outputOffset">The offset into the output byte array from which to begin writing data.</param>
            /// <returns>The number of bytes written.</returns>
            public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
            {
                return _cipher.ProcessBytes(inputBuffer, inputOffset, inputCount, outputBuffer, outputOffset);
            }

            /// <summary>
            /// Transforms the specified region of the specified byte array.
            /// </summary>
            /// <param name="inputBuffer">The input for which to compute the transform.</param>
            /// <param name="inputOffset">The offset into the byte array from which to begin using data.</param>
            /// <param name="inputCount">The number of bytes in the byte array to use as data.</param>
            /// <returns>The computed transform.</returns>
            public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
            {
                return _cipher.DoFinal(inputBuffer, inputOffset, inputCount);
            }

            #endregion Public Methods

            #endregion Methods
        }

        #endregion Nested Types

        #region Constructors

        /// <summary>
        /// Initializes a new instance of the <see cref="Aes128Gcm" /> class.
        /// </summary>
        /// <param name="key">The key.</param>
        public Aes128Gcm(byte[] key)
        {
            ModeValue = (CipherMode)CIPHER_MODE_GCM;
            PaddingValue = PaddingMode.None;

            var cipher = CipherUtilities.GetCipher(NistObjectIdentifiers.IdAes128Gcm);
            var blockSizeInBits = cipher.GetBlockSize() * 8;

            LegalBlockSizesValue = new[] { new KeySizes(blockSizeInBits, blockSizeInBits, 0) };
            BlockSizeValue = blockSizeInBits;
            LegalKeySizesValue = new[] { new KeySizes(AES_128_KEY_BITS, AES_128_KEY_BITS, 0) };
            KeySizeValue = AES_128_KEY_BITS;
            KeyValue = key;

            FeedbackSizeValue = AES_GCM_MAC_BITS;
            IVValue = new byte[GCM_NONCE_BYTES];
        }

        #endregion Constructors

        #region Fields

        private static readonly SecureRandom _secureRandom = new SecureRandom();

        #endregion Fields

        #region Properties

        /// <summary>
        /// Gets or sets the initialization vector (<see cref="P:System.Security.Cryptography.SymmetricAlgorithm.IV" />) for the symmetric algorithm.
        /// </summary>
        /// <value>The iv.</value>
        /// <exception cref="System.ArgumentNullException">value</exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">CryptographyInvalidIVSize</exception>
        public override byte[] IV
        {
            get => base.IV;
            set
            {
                if (value == null)
                {
                    throw new ArgumentNullException("value");
                }

                if (value.Length != GCM_NONCE_BYTES)
                {
                    throw new CryptographicException();
                }

                IVValue = (byte[])value.Clone();
            }
        }

        /// <summary>
        /// Gets or sets the mode.
        /// </summary>
        /// <value>The mode.</value>
        public override CipherMode Mode
        {
            get => base.Mode;
            set { ModeValue = value; }
        }

        #endregion Properties

        #region Methods

        #region Public Methods

        /// <summary>
        /// When overridden in a derived class, creates a symmetric decryptor object with the specified <see cref="P:System.Security.Cryptography.SymmetricAlgorithm.Key" /> property and initialization vector (<see cref="P:System.Security.Cryptography.SymmetricAlgorithm.IV" />).
        /// </summary>
        /// <param name="rgbKey">The secret key to use for the symmetric algorithm.</param>
        /// <param name="rgbIV">The initialization vector to use for the symmetric algorithm.</param>
        /// <returns>A symmetric decryptor object.</returns>
        public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[] rgbIV)
        {
            var cipher = CipherUtilities.GetCipher(NistObjectIdentifiers.IdAes128Gcm);
            cipher.Init(false, new AeadParameters(new KeyParameter(rgbKey), AES_GCM_MAC_BITS, rgbIV));

            return new Transform(cipher);
        }

        /// <summary>
        /// When overridden in a derived class, creates a symmetric encryptor object with the specified <see cref="P:System.Security.Cryptography.SymmetricAlgorithm.Key" /> property and initialization vector (<see cref="P:System.Security.Cryptography.SymmetricAlgorithm.IV" />).
        /// </summary>
        /// <param name="rgbKey">The secret key to use for the symmetric algorithm.</param>
        /// <param name="rgbIV">The initialization vector to use for the symmetric algorithm.</param>
        /// <returns>A symmetric encryptor object.</returns>
        public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[] rgbIV)
        {
            var cipher = CipherUtilities.GetCipher(NistObjectIdentifiers.IdAes128Gcm);
            cipher.Init(true, new AeadParameters(new KeyParameter(rgbKey), AES_GCM_MAC_BITS, rgbIV));

            return new Transform(cipher);
        }

        /// <summary>
        /// When overridden in a derived class, generates a random initialization vector (<see cref="P:System.Security.Cryptography.SymmetricAlgorithm.IV" />) to use for the algorithm.
        /// </summary>
        public override void GenerateIV()
        {
            IV = new byte[GCM_NONCE_BYTES];
            _secureRandom.NextBytes(IV);
        }

        /// <summary>
        /// When overridden in a derived class, generates a random key (<see cref="P:System.Security.Cryptography.SymmetricAlgorithm.Key" />) to use for the algorithm.
        /// </summary>
        public override void GenerateKey()
        {
            Key = new byte[AES_128_KEY_BITS];
            _secureRandom.NextBytes(Key);
        }

        #endregion Public Methods

        #endregion Methods
    }
}
