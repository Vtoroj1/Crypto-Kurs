namespace Crypto.Core.Abstractions;

public interface IBlockCipher
{
    string Name { get; }

    int BlockSizeBytes { get; }

    IReadOnlyCollection<int> SupportedKeySizesBits { get; }

    IBlockCipherSession CreateSession(ReadOnlySpan<byte> key);
}
