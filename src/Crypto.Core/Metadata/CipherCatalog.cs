namespace Crypto.Core.Metadata;

public static class CipherCatalog
{
    private static readonly IReadOnlyList<int> SupportedKeySizes =
        Array.AsReadOnly(new[] { 128, 192, 256 });

    private static readonly IReadOnlyList<CipherDescriptor> AlgorithmsInternal =
        Array.AsReadOnly(new[]
        {
            new CipherDescriptor(
                CipherAlgorithm.Camellia,
                "Camellia",
                BlockSizeBytes: 16,
                SupportedKeySizesBits: SupportedKeySizes),
            new CipherDescriptor(
                CipherAlgorithm.Twofish,
                "Twofish",
                BlockSizeBytes: 16,
                SupportedKeySizes)
        });

    public static IReadOnlyList<CipherDescriptor> All => AlgorithmsInternal;

    public static CipherDescriptor Get(CipherAlgorithm algorithm) =>
        AlgorithmsInternal.FirstOrDefault(item => item.Id == algorithm)
        ?? throw new ArgumentOutOfRangeException(
            nameof(algorithm), algorithm, "Алгоритм не входит в вариант 8.");
}
