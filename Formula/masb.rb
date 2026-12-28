class Masb < Formula
  desc "MASB — MCP Access Security Broker (<1ms edge firewall, scanner & stdio airlock for AI agents)"
  homepage "https://github.com/agavish/MASB"
  url "https://registry.npmjs.org/masb-cli/-/masb-cli-0.1.0.tgz"
  license "MIT"

  depends_on "node"

  def install
    system "npm", "install", *std_npm_args
    bin.install_symlink Dir["#{libexec}/bin/*"]
  end

  test do
    assert_match "MASB", shell_output("#{bin}/masb --help")
  end
end
