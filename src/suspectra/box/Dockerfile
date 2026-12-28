# The sealed box. Built once on the user's own computer by `suspectra doctor --install`.
FROM node:24-slim@sha256:1e2a191da7ef812346099744c3eabe9206ad21fdde53e9c2f5d2eaa76aeb60e0 AS node

FROM python:3.13-slim@sha256:493c6c74ffc9a9c235ac232846b1fef2820e08dcdf3ac3218b31a9ca074ff66d
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends strace nftables iproute2 openssl curl wget git jq netcat-openbsd >/dev/null \
 && rm -rf /var/lib/apt/lists/*
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends tesseract-ocr tesseract-ocr-ara >/dev/null \
 && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY requirements.lock /tmp/requirements.lock
RUN pip install -q --root-user-action=ignore --no-cache-dir --no-deps --require-hashes -r /tmp/requirements.lock \
 && rm /tmp/requirements.lock \
 && useradd -m -u 1000 -s /bin/bash user \
 && node --version \
 # Programs in the box trust the fake internet's certificate, which is made new for every run.
 && ln -sf /run/trust/ca.pem /etc/ssl/certs/ca-certificates.crt
COPY guard.py read_images.py /
ENTRYPOINT ["python", "-I", "-X", "utf8", "/guard.py"]
