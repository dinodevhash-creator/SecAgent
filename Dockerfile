FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV GOPATH=/opt/go
ENV PATH="/opt/go/bin:/usr/local/go/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    dnsutils \
    git \
    golang-go \
    iputils-ping \
    jq \
    nmap \
    python3 \
    python3-pip \
    whois \
    && rm -rf /var/lib/apt/lists/*

# Install ProjectDiscovery & web recon tools
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/ffuf/ffuf/v2@latest && \
    rm -rf /root/.cache/go-build /opt/go/pkg

# Non-root user for safer sandbox execution
RUN useradd -m -s /bin/bash pentester && mkdir -p /workspace && chown -R pentester:pentester /workspace

USER pentester
WORKDIR /workspace

CMD ["/bin/bash"]
