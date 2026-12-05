namespace Crypto.Core.Metadata;

public sealed record CipherDescriptor(
    CipherAlgorithm Id,
    string Name,
    int BlockSizeBytes,
    IReadOnlyList<int> SupportedKeySizesBits);
