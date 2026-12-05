using Crypto.Core.Abstractions;
using Crypto.Core.Camellia;
using Xunit;

namespace Crypto.Tests;

public sealed class CamelliaTests
{
    public static IEnumerable<object[]> OfficialTestVectors()
    {
        const string key128 = "0123456789ABCDEFFEDCBA9876543210";
        const string key192 = "0123456789ABCDEFFEDCBA98765432100011223344556677";
        const string key256 = "0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF";
        const string plaintext = "0123456789ABCDEFFEDCBA9876543210";

        yield return new object[] { key128, plaintext, "67673138549669730857065648EABE43" };
        yield return new object[] { key192, plaintext, "B4993401B3E996F84EE5CEE7D79B09B9" };
        yield return new object[] { key256, plaintext, "9ACC237DFF16D76C20EF7C919E3A7509" };
    }

    [Theory]
    [MemberData(nameof(OfficialTestVectors))]
    public void EncryptBlock_MatchesOfficialSpecificationVector(
        string keyHex, string plaintextHex, string expectedCiphertextHex)
    {
        var cipher = new CamelliaCipher();
        byte[] key = Convert.FromHexString(keyHex);
        byte[] plaintext = Convert.FromHexString(plaintextHex);
        byte[] ciphertext = new byte[16];

        using IBlockCipherSession session = cipher.CreateSession(key);
        session.EncryptBlock(plaintext, ciphertext);

        Assert.Equal(expectedCiphertextHex, Convert.ToHexString(ciphertext));
    }

    [Theory]
    [MemberData(nameof(OfficialTestVectors))]
    public void DecryptBlock_RestoresOfficialPlaintext(
        string keyHex, string plaintextHex, string ciphertextHex)
    {
        var cipher = new CamelliaCipher();
        byte[] key = Convert.FromHexString(keyHex);
        byte[] ciphertext = Convert.FromHexString(ciphertextHex);
        byte[] plaintext = new byte[16];

        using IBlockCipherSession session = cipher.CreateSession(key);
        session.DecryptBlock(ciphertext, plaintext);

        Assert.Equal(plaintextHex, Convert.ToHexString(plaintext));
    }

    [Fact]
    public void CreateSession_RejectsUnsupportedKeyLength()
    {
        var cipher = new CamelliaCipher();
        Assert.Throws<ArgumentException>(() => cipher.CreateSession(new byte[20]));
    }

    [Fact]
    public void EncryptBlock_RejectsIncorrectBlockLength()
    {
        var cipher = new CamelliaCipher();
        using IBlockCipherSession session = cipher.CreateSession(new byte[16]);

        Assert.Throws<ArgumentException>(() => session.EncryptBlock(new byte[15], new byte[16]));
        Assert.Throws<ArgumentException>(() => session.EncryptBlock(new byte[16], new byte[15]));
    }

    [Fact]
    public void Session_RejectsUseAfterDispose()
    {
        var cipher = new CamelliaCipher();
        IBlockCipherSession session = cipher.CreateSession(new byte[16]);
        session.Dispose();

        Assert.Throws<ObjectDisposedException>(() => session.EncryptBlock(new byte[16], new byte[16]));
    }
}
