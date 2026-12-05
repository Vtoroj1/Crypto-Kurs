using Crypto.Core.Abstractions;

namespace Crypto.Core.Camellia;

public sealed class CamelliaCipher : IBlockCipher
{
    private static readonly IReadOnlyCollection<int> KeySizes = Array.AsReadOnly(new[] { 128, 192, 256 });

    public string Name => "Camellia";

    public int BlockSizeBytes => 16;

    public IReadOnlyCollection<int> SupportedKeySizesBits => KeySizes;

    public IBlockCipherSession CreateSession(ReadOnlySpan<byte> key)
    {
        CipherKeyValidator.Validate(this, key);
        return new CamelliaSession(key);
    }
}
