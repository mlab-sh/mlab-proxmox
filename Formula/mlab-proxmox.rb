class MlabProxmox < Formula
  desc "CLI over the Proxmox VE API, for passive infrastructure security work"
  homepage "https://github.com/mlab-sh/mlab-proxmox"
  version "1.0.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-proxmox/releases/download/v#{version}/mlab-proxmox-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "865a152bf55758681bfc8025b9a1c3ffe53c22415928f71e02d116151594ceef"
    else
      url "https://github.com/mlab-sh/mlab-proxmox/releases/download/v#{version}/mlab-proxmox-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "9e754491e69e810beb9ebc87f54e88432ca60a94f7a1f406e25a5ec7a8ac61bc"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/mlab-sh/mlab-proxmox/releases/download/v#{version}/mlab-proxmox-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "8c0b6f84d0dc028bec4cfd9dbb313f906810cb776aab09e287b97186bdf2b716"
    elsif Hardware::CPU.arm?
      url "https://github.com/mlab-sh/mlab-proxmox/releases/download/v#{version}/mlab-proxmox-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "fee62e2bbd508b174c51d6b0741bacd8c60fe5daefe787984d5f6f868590e4eb"
    end
  end

  def install
    bin.install "mlab-proxmox"
  end

  test do
    assert_match "mlab-proxmox", shell_output("#{bin}/mlab-proxmox --version")
  end
end
