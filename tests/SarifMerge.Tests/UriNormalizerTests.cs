using SarifMerge.Sarif;

namespace SarifMerge.Tests;

public class UriNormalizerTests
{
    [Theory]
    [InlineData("src/app.py", "src/app.py")]
    [InlineData("./src/app.py", "src/app.py")]
    [InlineData(".\\src\\app.py", "src/app.py")]
    [InlineData("src\\app.py", "src/app.py")]
    [InlineData("  src/app.py  ", "src/app.py")]
    public void Normalizes_to_forward_slashes_without_dot_prefix(string input, string expected)
    {
        Assert.Equal(expected, UriNormalizer.Normalize(input));
    }

    [Fact]
    public void Converts_file_urls_to_paths()
    {
        Assert.Equal("/home/runner/app/src/app.py", UriNormalizer.Normalize("file:///home/runner/app/src/app.py"));
    }

    [Fact]
    public void Empty_input_stays_empty()
    {
        Assert.Equal(string.Empty, UriNormalizer.Normalize(null));
        Assert.Equal(string.Empty, UriNormalizer.Normalize("   "));
    }

    [Fact]
    public void Strip_root_removes_the_prefix_only_when_present()
    {
        Assert.Equal("src/app.py", UriNormalizer.StripRoot("src/app.py", "/home/runner/app"));
        Assert.Equal("app.py", UriNormalizer.StripRoot("/home/runner/app/app.py", "/home/runner/app"));
        Assert.Equal("/other/app.py", UriNormalizer.StripRoot("/other/app.py", "/home/runner/app"));
    }

    [Fact]
    public void Strip_root_tolerates_trailing_slash_and_backslashes()
    {
        Assert.Equal("app.py", UriNormalizer.StripRoot("C:/work/app/app.py", "C:\\work\\app\\"));
    }
}
