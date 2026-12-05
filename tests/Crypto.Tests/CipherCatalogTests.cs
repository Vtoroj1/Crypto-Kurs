using Crypto.Core.Metadata;
using Xunit;

namespace Crypto.Tests;

public sealed class CipherCatalogTests
{
    [Fact]
    public void ContainsCamelliaAndTwofish()
    {
        Assert.Equal(2, CipherCatalog.All.Count);
        Assert.Contains(CipherCatalog.All, item => item.Id == CipherAlgorithm.Camellia);
        Assert.Contains(CipherCatalog.All, item => item.Id == CipherAlgorithm.Twofish);
    }

    [Theory]
    [InlineData(CipherAlgorithm.Camellia)]
    [InlineData(CipherAlgorithm.Twofish)]
    public void Have128BitBlock(CipherAlgorithm algorithm)
    {
        Assert.Equal(16, CipherCatalog.Get(algorithm).BlockSizeBytes);
    }

    [Theory]
    [InlineData(CipherAlgorithm.Camellia)]
    [InlineData(CipherAlgorithm.Twofish)]
    public void DeclareSupportedKeySizes(CipherAlgorithm algorithm)
    {
        Assert.Equal(
            new[] { 128, 192, 256 },
            CipherCatalog.Get(algorithm).SupportedKeySizesBits);
    }
}
