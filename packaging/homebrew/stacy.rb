class Stacy < Formula
  desc "Fast, memory-safe multi-protocol CLI downloader and JSON-RPC 2.0 daemon"
  homepage "https://github.com/IsmeetXD/Stacy"
  url "https://github.com/IsmeetXD/Stacy/archive/refs/tags/v0.1.6.tar.gz"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/IsmeetXD/Stacy.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/stacy-cli")
    generate_completions_from_executable(bin/"stacy", "--generate-completions", shells: [:bash, :zsh, :fish])
    (man1/"stacy.1").write Utils.safe_popen_read(bin/"stacy", "--generate-man")
  end

  test do
    assert_match "stacy #{version}", shell_output("#{bin}/stacy --version")
  end
end
