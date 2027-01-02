FROM ghcr.io/astral-sh/uv:python3.12-trixie-slim
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get -o Acquire::Retries=2 update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends php-cli php-sqlite3 php-mysql php-xml php-curl php-gd php-intl php-mbstring php-zip php-gmp php-ldap phpunit && rm -rf /var/lib/apt/lists/*
USER 65534:65534
