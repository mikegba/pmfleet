class Pmfleet < Formula
  desc "Tri-OS Fleet Good-Minute SLO, Six-Lens Exposure & Blast-Radius Control Tower"
  homepage "https://github.com/mikegba/pmfleet"
  # Replace sha256 with the release tarball checksum when tagging v0.4.0, or install via `--HEAD`.
  url "https://github.com/mikegba/pmfleet/archive/refs/tags/v0.4.0.tar.gz"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  head "https://github.com/mikegba/pmfleet.git", branch: "main"
  license "Apache-2.0"

  depends_on "python@3.12"

  def install
    libexec.install "pmfleet", "deploy", "grafana"

    (bin/"pmfleet").write <<~EOS
      #!/bin/sh
      export PYTHONPATH="#{libexec}${PYTHONPATH:+:$PYTHONPATH}"
      exec "#{Formula["python@3.12"].opt_bin}/python3.12" -u -m pmfleet.web_server "$@"
    EOS
    chmod 0755, bin/"pmfleet"
  end

  def post_install
    (var/"log/pmfleet").mkpath
  end

  service do
    run [
      Formula["python@3.12"].opt_bin/"python3.12",
      "-u", "-m", "pmfleet.web_server",
      "--host", "127.0.0.1",
      "--port", "8775",
      "--role", "standalone",
      "--no-seed",
    ]
    working_dir libexec
    keep_alive true
    environment_variables PYTHONUNBUFFERED: "1",
                          PYTHONPATH: libexec.to_s
    log_path var/"log/pmfleet/pmfleet.stdout.log"
    error_log_path var/"log/pmfleet/pmfleet.stderr.log"
  end

  test do
    system Formula["python@3.12"].opt_bin/"python3.12", "-c",
           "import sys; sys.path.insert(0, '#{libexec}'); import pmfleet"
  end
end
