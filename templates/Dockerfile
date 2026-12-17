# The image this workspace runs.
#
# `vscbox up` builds it every time. Cached layers make an unchanged file cost a
# second or two, so this is the one place to add a toolchain: nothing installed
# by hand inside the container survives `vscbox reset`, and everything here
# does. Edit with `vscbox edit <name>`, apply with `vscbox up <name>`.
#
# Almost everything below is commented out. Uncomment the stanzas you need;
# each one is self-contained and says what it depends on. They are grouped by
# category and ordered by how widely used each is among professional
# developers (Stack Overflow Developer Survey, 2025).
#
# Stanzas that download a binary detect the CPU architecture with
# `dpkg --print-architecture` (amd64 or arm64), so they work on both Intel and
# Apple Silicon Macs unchanged.
#
# The build context is this directory and nothing else. Anything you COPY must
# sit next to this file; the workspace's secrets are never sent to the builder,
# and neither is your code, which is a Docker volume rather than a directory.
#
# How vscbox reads the stanzas (`vscbox stanzas <name>` lists them, and
# `vscbox stanza <name> on|off <stanza>` switches one, as the web console does):
#   - a stanza runs from its `# --- ` title to the next blank line;
#   - `# vscbox-stanza: <id>` names it; one without that line is not listed;
#   - `# vscbox-needs: <id>...` names the stanzas it depends on;
#   - `# vscbox-egress: <host>...` names the hosts its tools reach from inside
#     the box, which join egress.allow while the stanza is on;
#   - an instruction starts at a line beginning RUN, ARG, ENV, COPY, USER or
#     WORKDIR (after one optional #) and continues while the line before it
#     ends in a backslash. Every other # line is prose, and is never touched;
#   - switching a stanza removes exactly one # from each instruction line, or
#     adds one. A stanza you commented half-way by hand is left for you to
#     finish: vscbox reports it as mixed and will not switch it.

# The base. Set VSCBOX_BASE_IMAGE in vscbox.conf rather than editing this line,
# so a team image is one setting shared across workspaces. Whatever it is, it
# must derive from codercom/code-server: the container serves the editor on
# port 8080 as user `coder`, and the compose file assumes both.
ARG VSCBOX_BASE_IMAGE=codercom/code-server:latest
FROM ${VSCBOX_BASE_IMAGE}

USER root

# =============================================================================
# Baseline — the only thing installed by default. Small on purpose.
# =============================================================================
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git jq less ripgrep unzip \
 && rm -rf /var/lib/apt/lists/*

# Where your code lives in the box. It is a Docker volume, and Docker seeds a
# fresh named volume from the image's content at that path — ownership
# included. So the directory must exist here and belong to coder: without this
# line the volume comes up owned by root and the editor cannot write to it.
RUN install -d -o coder -g coder -m 755 /workspace

# Remove code-server's passwordless sudo rule and strip setuid from sudo.
# On an ordinary box no-new-privileges already blocks sudo; with
# VSCBOX_DOCKER=true no-new-privileges must come off for rootlesskit, and
# without this line `sudo` grants instant root with all 14 default capabilities.
RUN rm -f /etc/sudoers.d/nopasswd \
 && if [ -e /usr/bin/sudo ]; then chmod u-s /usr/bin/sudo; fi

# =============================================================================
# Languages
# =============================================================================

# --- 1. JavaScript / TypeScript — Node 24 LTS, npm, and corepack (pnpm, yarn)
# vscbox-stanza: node
# vscbox-egress: registry.npmjs.org registry.yarnpkg.com
#RUN curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
# && apt-get install -y nodejs && rm -rf /var/lib/apt/lists/* \
# && corepack enable

# --- 2. Python 3 — pip, venv, pipx, and uv
# vscbox-stanza: python
# vscbox-egress: pypi.org files.pythonhosted.org
#     Database drivers: pick ones that ship built, and nothing more is needed
#     here — psycopg[binary] (PostgreSQL), PyMySQL (MySQL, MariaDB), pymssql
#     (SQL Server), redis, pymongo. mysqlclient, Django's default for MySQL,
#     compiles against libraries this image lacks: it needs the C / C++ stanza
#     (5.) and default-libmysqlclient-dev added to this RUN.
#RUN apt-get update && apt-get install -y --no-install-recommends \
#      python3 python3-pip python3-venv pipx \
# && rm -rf /var/lib/apt/lists/* \
# && curl -LsSf https://astral.sh/uv/install.sh | UV_INSTALL_DIR=/usr/local/bin sh

# --- 3. C# / .NET 10 SDK (LTS)
# vscbox-stanza: dotnet
# vscbox-egress: api.nuget.org
#RUN curl -fsSL https://dot.net/v1/dotnet-install.sh | bash -s -- \
#      --channel 10.0 --install-dir /usr/share/dotnet \
# && ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet
#ENV DOTNET_CLI_TELEMETRY_OPTOUT=1

# --- 4. Java — Amazon Corretto 21 (LTS), Maven, Gradle   (Java 25: see 4b. Kotlin: see 9.)
# vscbox-stanza: java
#     Corretto comes from Amazon's own apt repository rather than the base
#     image's distribution, so the JDK you get does not depend on which Debian
#     the base image happens to be built on. That is not hypothetical: this
#     stanza previously pinned a distribution JDK package, the base image
#     stopped carrying that version when it moved to Debian 13, and the build
#     failed with "Unable to locate package". Corretto is
#     the default here and the only JDK these templates name.
#
#     USING TESTCONTAINERS? It needs 2.0.2 or later against the current Docker,
#     plus two settings in the box; the Docker stanza has the recipe and the
#     README explains why. Uncommenting this stanza and the Docker one is not
#     enough on its own.
#
#     Maven and Gradle do not read HTTPS_PROXY. Pass the proxy as JVM settings:
#       MAVEN_OPTS='-Dhttps.proxyHost=egress -Dhttps.proxyPort=3128'
#       GRADLE_OPTS='-Dhttps.proxyHost=egress -Dhttps.proxyPort=3128'
#     (JAVA_TOOL_OPTIONS works too but prints a banner on every JVM start.)
# vscbox-egress: apt.corretto.aws repo.maven.apache.org repo1.maven.org plugins.gradle.org plugins-artifacts.gradle.org services.gradle.org
#RUN apt-get update && apt-get install -y --no-install-recommends gnupg \
# && curl -fsSL https://apt.corretto.aws/corretto.key \
#      | gpg --dearmor -o /usr/share/keyrings/corretto.gpg \
# && echo "deb [signed-by=/usr/share/keyrings/corretto.gpg] https://apt.corretto.aws stable main" \
#      > /etc/apt/sources.list.d/corretto.list \
# && apt-get update && apt-get install -y --no-install-recommends \
#      java-21-amazon-corretto-jdk maven gradle \
# && rm -rf /var/lib/apt/lists/*

# --- 4b. Java 25 — Corretto 25 (LTS) as the default JDK, beside 21; needs Java (4.)
# vscbox-stanza: java-25
# vscbox-needs: java
#     An add-on to the Java stanza, not a replacement: it reuses that stanza's
#     Corretto repository, Maven and Gradle, so switch both on. Java 21 stays
#     installed, and JAVA_HOME and PATH below make 25 the one you get. For one
#     shell, go back with:
#       export JAVA_HOME=/usr/lib/jvm/java-21-amazon-corretto PATH="/usr/lib/jvm/java-21-amazon-corretto/bin:$PATH"
#     The cost is a second JDK in the image, a few hundred MB.
#
#     WHY 21 IS STILL THE DEFAULT. Java 25 itself is fine; your project's tools
#     may not be. Anything that reads or writes bytecode must know Java 25's
#     class file version (69), or it fails with "Unsupported class file major
#     version 69". Check, before you switch:
#       - Gradle runs on Java 25 from 9.1. The `gradle` the Java stanza
#         installs is Debian's and older than that: use your project's wrapper
#         (./gradlew), at 9.1 or later.
#       - Maven runs on it as it is. Compile for it with maven.compiler.release
#         set to 25, and update the plugins that read bytecode.
#       - Libraries built on ASM or ByteBuddy — JaCoCo, Lombok, Mockito, Spring,
#         Hibernate — need releases that support Java 25.
#       - Kotlin targets Java 25 from 2.3. The Kotlin stanza (9.) pins 2.4;
#         a project's own Kotlin Gradle plugin version is what decides.
#       - Testcontainers: the recipe in the Docker stanza was proven on 21.
#     The build checks that `java` is 25 and stops if it is not: a JDK that
#     lands somewhere other than JAVA_HOME would otherwise leave you on 21.
#ENV JAVA_HOME=/usr/lib/jvm/java-25-amazon-corretto
#ENV PATH="${JAVA_HOME}/bin:${PATH}"
#RUN apt-get update && apt-get install -y --no-install-recommends \
#      java-25-amazon-corretto-jdk \
# && rm -rf /var/lib/apt/lists/* \
# && java -version 2>&1 | grep -q '^openjdk version "25'

# --- 5. C / C++ — GCC, Clang, CMake, GDB, Make
# vscbox-stanza: c-cpp
#RUN apt-get update && apt-get install -y --no-install-recommends \
#      build-essential clang clang-format clangd cmake gdb pkg-config \
# && rm -rf /var/lib/apt/lists/*

# --- 6. PHP — CLI, common extensions, database drivers, Composer
# vscbox-stanza: php
# vscbox-egress: repo.packagist.org
#     The database drivers are extensions, which Composer cannot install, so
#     they are here: one for each server `vscbox add` offers except SQL Server
#     (MySQL and MariaDB share php-mysql), plus SQLite.
#RUN apt-get update && apt-get install -y --no-install-recommends \
#      php-cli php-curl php-mbstring php-xml php-zip composer \
#      php-mysql php-pgsql php-sqlite3 php-redis php-mongodb \
# && rm -rf /var/lib/apt/lists/*

# --- 7. Go
# vscbox-stanza: go
#     go.dev and dl.google.com are where `go` fetches a newer toolchain when a
#     go.mod asks for one (GOTOOLCHAIN), and golang.org is the golang.org/x
#     import path's home.
# vscbox-egress: proxy.golang.org sum.golang.org go.dev dl.google.com golang.org
#RUN ARCH="$(dpkg --print-architecture)" && GO_VERSION=1.27.4 \
# && curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${ARCH}.tar.gz" | tar -C /usr/local -xz
#ENV PATH="/usr/local/go/bin:${PATH}"

# --- 8. Rust — rustup, installed under /usr/local so it is part of the image
# vscbox-stanza: rust
# vscbox-egress: index.crates.io static.crates.io
#     rather than of /home/coder, which the home volume shadows after the
#     first start. Writable by coder so `cargo install` works in the box.
#ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo \
#    PATH="/usr/local/cargo/bin:${PATH}"
#RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path \
# && chmod -R a+w "$RUSTUP_HOME" "$CARGO_HOME"

# --- 9. Kotlin — compiler; needs Java (4.)
# vscbox-stanza: kotlin
# vscbox-needs: java
#RUN KOTLIN_VERSION=2.4.21 \
# && curl -fsSLo /tmp/kotlin.zip "https://github.com/JetBrains/kotlin/releases/download/v${KOTLIN_VERSION}/kotlin-compiler-${KOTLIN_VERSION}.zip" \
# && unzip -q /tmp/kotlin.zip -d /opt && rm /tmp/kotlin.zip
#ENV PATH="/opt/kotlinc/bin:${PATH}"

# --- 10. Ruby — with Bundler, and the libraries the pg and mysql2 gems build against
# vscbox-stanza: ruby
# vscbox-egress: rubygems.org index.rubygems.org
#RUN apt-get update && apt-get install -y --no-install-recommends \
#      ruby-full build-essential libpq-dev default-libmysqlclient-dev \
# && rm -rf /var/lib/apt/lists/* && gem install bundler

# =============================================================================
# Databases
#
# Each database is two things. The client goes in this image: that is the RUN
# line in each stanza. The server runs as a second container next to the
# editor, from the official image, with its data in its own named volume —
# and that is one command, not something to paste in here:
#
#     vscbox add <name> postgres        (vscbox add <name> lists them all)
#
# It writes services/postgres.yaml, which `vscbox up` merges in. The box then
# reaches the server by its service name. Data survives `vscbox reset`; the
# passwords are dev-only and the ports are reachable only from inside the VM.
# =============================================================================

# --- PostgreSQL — psql            server: vscbox add <name> postgres
# vscbox-stanza: psql
#RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client \
# && rm -rf /var/lib/apt/lists/*
#     connect:  psql postgresql://postgres:dev@postgres/postgres

# --- MySQL — mysql client         server: vscbox add <name> mysql
# vscbox-stanza: mysql
#     Debian's mysql client is MariaDB's, which checks the server's TLS
#     certificate by default; MySQL's own is self-signed, so the check cannot
#     pass and the connection is refused before the password. The option
#     below keeps TLS and skips only that check, inside the VM's network.
#RUN apt-get update && apt-get install -y --no-install-recommends default-mysql-client \
# && rm -rf /var/lib/apt/lists/*
#     connect:  mysql --skip-ssl-verify-server-cert -h mysql -u root -pdev

# --- SQLite — library and shell; there is no server to run
# vscbox-stanza: sqlite
#RUN apt-get update && apt-get install -y --no-install-recommends sqlite3 libsqlite3-dev \
# && rm -rf /var/lib/apt/lists/*

# --- Microsoft SQL Server — sqlcmd   server: vscbox add <name> mssql
# vscbox-stanza: mssql
#     (the server image is amd64-only; on Apple Silicon it runs under emulation)
#RUN apt-get update && apt-get install -y --no-install-recommends bzip2 \
# && rm -rf /var/lib/apt/lists/* \
# && ARCH="$(dpkg --print-architecture)" \
# && curl -fsSL "https://github.com/microsoft/go-sqlcmd/releases/latest/download/sqlcmd-linux-${ARCH}.tar.bz2" \
#    | tar -C /usr/local/bin -xj sqlcmd
#     connect:  sqlcmd -S mssql -U sa -P 'Dev_Passw0rd!'

# --- Redis — redis-cli            server: vscbox add <name> redis
# vscbox-stanza: redis
#RUN apt-get update && apt-get install -y --no-install-recommends redis-tools \
# && rm -rf /var/lib/apt/lists/*
#     connect:  redis-cli -h redis

# --- MongoDB — mongosh (needs Node, 1.)   server: vscbox add <name> mongo
# vscbox-stanza: mongosh
# vscbox-needs: node
#RUN npm install -g mongosh
#     connect:  mongosh mongodb://mongo

# --- MariaDB — same client as MySQL   server: vscbox add <name> mariadb
# vscbox-stanza: mariadb
#RUN apt-get update && apt-get install -y --no-install-recommends default-mysql-client \
# && rm -rf /var/lib/apt/lists/*
#     connect:  mysql -h mariadb -u root -pdev

# --- Elasticsearch — curl is the client   server: vscbox add <name> elasticsearch
#     connect:  curl http://elasticsearch:9200

# =============================================================================
# Containers, Kubernetes, cloud, infrastructure
#
# A box has no Docker daemon unless you ask for one, and asking takes a
# Docker-capable named VM (`vscbox vm create <vm> --docker`) and
# VSCBOX_DOCKER=true in the workspace's own vscbox.conf (`vscbox help`). Even
# then the box runs a daemon of its OWN: the VM's socket is never handed over, and
# `vscbox verify` fails if it ever appears in a box. The tools below talk to
# remote services over the network and need none of that.
# Sign in to each *inside* the box with its device-code flow (see README).
# =============================================================================

# --- Docker in the box — a rootless daemon of this box's own
# vscbox-stanza: docker
#     Needs VSCBOX_DOCKER=true (see `vscbox help`); without it this installs
#     fine and simply never starts a daemon. With it you get `docker build`,
#     `docker run`, `docker compose` on your own project, and Testcontainers:
#     containers run INSIDE this box, so a published port is on this box's own
#     localhost and nothing needs pointing anywhere.
#
#     Read README.md, "Docker inside the box" before turning the setting
#     on. The box runs without seccomp, AppArmor or the masked-path
#     protections, because a rootless daemon needs all three off.
#
#     Two things here are not optional and are not obvious:
#       * Debian ships newuidmap/newgidmap setuid-root. That does NOT work
#         here; file capabilities do. They must be baked into this layer —
#         setting them on a running container has no effect.
#       * The daemon's storage must be the volume vscbox mounts, and this
#         image has to create the directory owned by coder, or the volume
#         seeds root-owned and the daemon dies on chmod.
#     The egress line covers both halves: download.docker.com to INSTALL
#     Docker, and Docker Hub to pull the images you then run. The daemon is a
#     process in this box, so its pulls go through the box's egress proxy and
#     are subject to egress.allow like everything else — which is the point,
#     and means an unlisted registry is refused rather than quietly reached.
#     For another registry, add it: vscbox allow <name> registry.example.com
#     A registry may also serve blobs from a CDN host it does not advertise —
#     Docker Hub uses two. If a pull fails on a name you did not expect,
#     `vscbox egress <name>` shows exactly what was refused, and
#     `vscbox allow` adds it.
#     JAVA TESTCONTAINERS: 2.0.2 or later (1.21.4 on 1.x), and two settings.
#     Earlier releases ask for Docker API 1.32, which Docker 29 refuses as
#     "too old", and fail with "Could not find a valid Docker environment". Then:
#
#       1. put this in ~/.testcontainers.properties INSIDE the box:
#            ryuk.container.privileged=false
#          Ryuk starts privileged by default, and a privileged container cannot
#          start here -- the box has no CAP_SYS_ADMIN to remount /sys. The
#          environment variable TESTCONTAINERS_RYUK_PRIVILEGED does NOT work;
#          only the properties file does (measured, not assumed). The file has
#          to be written at runtime: /home/coder is a volume, so anything this
#          Dockerfile writes there is shadowed the first time it is created.
#       2. export TESTCONTAINERS_HOST_OVERRIDE=localhost
#          Under rootless Docker the daemon bridge lives in RootlessKit own
#          network namespace, so published ports appear on the box localhost
#          and not on the 172.17.0.1 gateway Testcontainers would otherwise
#          try. Without this: "Network is unreachable".
#
#     Stuck on an older Testcontainers? DOCKER_VERSION=28.5.2 below still works
#     with it, at the cost of a Docker major that no longer gets fixes.
# vscbox-egress: download.docker.com docker.io registry-1.docker.io auth.docker.io production.cloudflare.docker.com production.cloudfront.docker.com
#     Empty means the current Docker release. Set it to downgrade -- 28.5.2 for
#     a Testcontainers older than 2.0.2. Unset entirely, it also means current,
#     so uncommenting the RUN without this line is safe.
#ARG DOCKER_VERSION=
#RUN apt-get update && apt-get install -y --no-install-recommends \
#      ca-certificates curl uidmap dbus-user-session fuse-overlayfs iproute2 \
#      slirp4netns iptables libcap2-bin \
# && install -m0755 -d /etc/apt/keyrings \
# && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
# && chmod a+r /etc/apt/keyrings/docker.asc \
# && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
#      > /etc/apt/sources.list.d/docker.list \
# && . /etc/os-release \
# && V="${DOCKER_VERSION:+=5:${DOCKER_VERSION}-1~debian.${VERSION_ID}~${VERSION_CODENAME}}" \
# && apt-get update && apt-get install -y --no-install-recommends \
#      "docker-ce$V" "docker-ce-cli$V" "docker-ce-rootless-extras$V" \
#      containerd.io docker-buildx-plugin docker-compose-plugin \
# && rm -rf /var/lib/apt/lists/* \
# && echo 'coder:100000:65536' > /etc/subuid \
# && echo 'coder:100000:65536' > /etc/subgid \
# && chmod u-s /usr/bin/newuidmap /usr/bin/newgidmap \
# && setcap cap_setuid+ep /usr/bin/newuidmap \
# && setcap cap_setgid+ep /usr/bin/newgidmap \
# && install -d -o coder -g coder -m 0700 /home/coder/.local/share/docker \
# && systemctl disable docker.service docker.socket 2>/dev/null || true

# --- GitHub CLI (gh). Sign in with `vscbox secret <name> github`, not gh auth login
# vscbox-stanza: github-cli
#     gh reads GH_TOKEN, which the box holds only as a placeholder: the proxy
#     adds the real token on its way to GitHub. `gh auth login` would write the
#     real one into this box instead. From GitHub's own apt repository; Debian's
#     package lags it by years.
#RUN install -d -m 755 /etc/apt/keyrings \
# && curl -fsSLo /etc/apt/keyrings/githubcli-archive-keyring.gpg https://cli.github.com/packages/githubcli-archive-keyring.gpg \
# && chmod 644 /etc/apt/keyrings/githubcli-archive-keyring.gpg \
# && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list \
# && apt-get update && apt-get install -y --no-install-recommends gh \
# && rm -rf /var/lib/apt/lists/*

# --- Kubernetes — kubectl, Helm, kustomize, k9s
# vscbox-stanza: kubernetes
#RUN ARCH="$(dpkg --print-architecture)" \
# && curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/${ARCH}/kubectl" \
# && chmod +x /usr/local/bin/kubectl \
# && curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-4 | bash \
# && KUSTOMIZE_VERSION=5.8.3 \
# && curl -fsSL "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv${KUSTOMIZE_VERSION}/kustomize_v${KUSTOMIZE_VERSION}_linux_${ARCH}.tar.gz" | tar -C /usr/local/bin -xz kustomize \
# && curl -fsSL "https://github.com/derailed/k9s/releases/latest/download/k9s_Linux_${ARCH}.tar.gz" | tar -C /usr/local/bin -xz k9s

# --- AWS CLI v2      (sign in: aws sso login --use-device-code)
# vscbox-stanza: aws
#     Egress: AWS has a host per service and per region, so this stanza adds
#     none. A wildcard over amazonaws.com would also admit every S3 bucket,
#     anyone's, as somewhere to send what the box has read. Allow what you use;
#     for sign-in through IAM Identity Center and S3, in us-east-1:
#       vscbox allow <name> oidc.us-east-1.amazonaws.com portal.sso.us-east-1.amazonaws.com \
#         sts.us-east-1.amazonaws.com s3.us-east-1.amazonaws.com
#     and `vscbox egress <name>` names whatever else a command was refused.
#     Credentials: the device-code sign-in leaves a short-lived token in the
#     box, which is the better trade. Access keys cannot go through the proxy
#     (AWS signs each request with the secret rather than sending it), so they
#     would be `vscbox secret <name> AWS_SECRET_ACCESS_KEY --env`: in the box,
#     readable by anything running there.
#RUN ARCH="$(uname -m)" \
# && curl -fsSLo /tmp/awscli.zip "https://awscli.amazonaws.com/awscli-exe-linux-${ARCH}.zip" \
# && unzip -q /tmp/awscli.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws /tmp/awscli.zip

# --- Azure CLI       (sign in: az login --use-device-code)
# vscbox-stanza: azure
#RUN curl -sL https://aka.ms/InstallAzureCLIDeb | bash

# --- Google Cloud CLI (sign in: gcloud auth login --no-browser)
# vscbox-stanza: gcloud
#RUN curl -fsSL https://sdk.cloud.google.com | bash -s -- --disable-prompts --install-dir=/opt \
# && ln -s /opt/google-cloud-sdk/bin/gcloud /usr/local/bin/gcloud \
# && ln -s /opt/google-cloud-sdk/bin/gsutil /usr/local/bin/gsutil

# --- Terraform
# vscbox-stanza: terraform
#RUN ARCH="$(dpkg --print-architecture)" && TF_VERSION=1.17.2 \
# && curl -fsSLo /tmp/tf.zip "https://releases.hashicorp.com/terraform/${TF_VERSION}/terraform_${TF_VERSION}_linux_${ARCH}.zip" \
# && unzip -q /tmp/tf.zip -d /usr/local/bin && rm /tmp/tf.zip

# --- OpenTofu (the open-source Terraform fork)
# vscbox-stanza: opentofu
#RUN curl -fsSL https://get.opentofu.org/install-opentofu.sh | bash -s -- --install-method deb

# =============================================================================
# AI coding agents — run them here, not on your Mac pointed at the same code (README).
# =============================================================================

# --- Claude Code — needs Node (1.). Sign in with `vscbox secret <name> claude`
# vscbox-stanza: claude-code
# vscbox-needs: node
#     (or `claude-api` for a Console key). vscbox marks Claude Code's first-run
#     setup done, so `claude` starts on the token without a sign-in.
#RUN npm install -g @anthropic-ai/claude-code

# --- OpenAI Codex CLI (codex) — OpenAI's terminal coding agent
# vscbox-stanza: codex
#     A standalone native package from OpenAI's installer; it needs no Node.
#     Installed under /opt/codex (with symlinks in /usr/local/bin) rather than
#     under /root or /home/coder so coder can execute it and the home volume
#     never shadows it. Startup update checks are switched off in
#     /etc/codex/config.toml: the image decides which version is installed.
#     Two ways to sign in:
#       * OpenAI API key (proxy-injected, never in the box):
#           vscbox secret <name> openai
#       * ChatGPT account (interactive): run `codex login --device-auth` in the
#         box, which writes a session credential into the home volume instead.
# vscbox-egress: api.openai.com auth.openai.com chatgpt.com
#RUN CODEX_HOME=/opt/codex CODEX_INSTALL_DIR=/usr/local/bin CODEX_NON_INTERACTIVE=1 \
#      sh -c 'curl -fsSL https://chatgpt.com/codex/install.sh | sh' \
# && chmod -R a+rX /opt/codex \
# && codex --version \
# && install -d -m 755 /etc/codex \
# && printf '%s\n' 'check_for_update_on_startup = false' > /etc/codex/config.toml

# --- OpenCode — the open-source agent, any provider. Sign in with `vscbox secret`
# vscbox-stanza: opencode
#     A self-contained binary from OpenCode's own GitHub releases; it needs no
#     Node. Give it a provider's key with one of these, never with
#     `opencode auth login`, which would write the real key into this box:
#       vscbox secret <name> claude-api   Anthropic (a Console key; Anthropic does
#                                         not allow a Claude subscription here)
#       vscbox secret <name> openai       OpenAI
#       vscbox secret <name> openrouter   OpenRouter, one key for many models
#       vscbox secret <name> gemini       Google Gemini
#       vscbox secret <name> opencode     OpenCode Zen, OpenCode's own gateway
#       vscbox secret <name> xai          xAI (Grok)
#     Each puts a placeholder in the box and the real key on the wire, as for
#     Claude Code. The hosts below are those providers' APIs (Anthropic's is in
#     egress.allow already), models.opencode.ai, the model catalogue OpenCode
#     refreshes at start, and opencode.ai, which is Zen. The update check is
#     switched off: the image decides which version is installed, as for
#     Claude Code. For Gemini, OpenCode reads only GOOGLE_GENERATIVE_AI_API_KEY,
#     so the system config below points it at GEMINI_API_KEY, the variable the
#     `gemini` alias sets and Antigravity CLI reads too.
# vscbox-egress: models.opencode.ai opencode.ai api.openai.com openrouter.ai generativelanguage.googleapis.com api.x.ai
#ENV OPENCODE_DISABLE_AUTOUPDATE=1
#RUN ARCH="$(dpkg --print-architecture)" && { [ "$ARCH" = amd64 ] && ARCH=x64 || true; } \
# && curl -fsSL "https://github.com/anomalyco/opencode/releases/latest/download/opencode-linux-${ARCH}.tar.gz" \
#      | tar -C /usr/local/bin -xz opencode \
# && opencode --version \
# && install -d -m 755 /etc/opencode \
# && printf '%s\n' '{"provider": {"google": {"options": {"apiKey": "{env:GEMINI_API_KEY}"}}}}' > /etc/opencode/opencode.json

# --- Antigravity CLI (agy) — Google's terminal coding agent
# vscbox-stanza: antigravity
#     A self-contained native binary from Google's installer; it needs no Node.
#     Two ways to sign in:
#       * Gemini API key (proxy-injected, never in the box):
#           vscbox secret <name> gemini
#         then inside the box, set {"modelProvider": "gemini"} in
#         ~/.gemini/antigravity-cli/settings.json (agy ignores GEMINI_API_KEY
#         without that setting, and refuses to start with it if GEMINI_API_KEY
#         is unset).
#       * Google account (interactive): run `agy` and follow the remote
#         paste-code URL flow. That writes a session credential into the box's
#         home volume instead. Enterprise / GCP setups may also need
#         aiplatform.googleapis.com and businessaicode.googleapis.com
#         (`vscbox allow`).
#     Auto-updates are switched off: the image decides which version is
#     installed, as for Claude Code and OpenCode.
# vscbox-egress: generativelanguage.googleapis.com oauth2.googleapis.com www.googleapis.com aicode.googleapis.com cloudcode-pa.googleapis.com daily-cloudcode-pa.googleapis.com www.gstatic.com
#ENV AGY_CLI_DISABLE_AUTO_UPDATE=true
#RUN curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- --dir /usr/local/bin \
# && chmod 755 /usr/local/bin/agy \
# && rm -rf /root/.cache/antigravity \
# && agy --version

# --- Grok CLI (grok) — xAI's terminal coding agent
# vscbox-stanza: grok
#     A self-contained native binary from xAI's installer; it needs no Node.
#     Installed under a temporary HOME so the verified binary is copied
#     directly to /usr/local/bin/grok rather than symlinked into
#     /root/.grok/downloads (which coder could not read).
#     Two ways to sign in:
#       * xAI API key (proxy-injected, never in the box):
#           vscbox secret <name> xai
#       * Interactive subscription sign-in (SuperGrok / X Premium+): run `grok`
#         in the box, which writes a session credential into the home volume
#         instead. If sign-in asks for another host, `vscbox egress` names it
#         and `vscbox allow` permits it.
#     Auto-updates are switched off: the image decides which version is
#     installed, as for Claude Code and OpenCode.
# vscbox-egress: api.x.ai auth.x.ai grok.com cli-chat-proxy.grok.com
#ENV GROK_DISABLE_AUTOUPDATER=1
#RUN HOME=/tmp/grok-install GROK_BIN_DIR=/tmp/grok-install/bin PATH="/tmp/grok-install/bin:${PATH}" \
#      sh -c 'curl -fsSL https://x.ai/cli/install.sh | bash' \
# && install -m 755 /tmp/grok-install/bin/grok /usr/local/bin/grok \
# && rm -rf /tmp/grok-install \
# && grok --version

# --- Aider — needs Python (2.); pipx keeps it out of the system site-packages
# vscbox-stanza: aider
# vscbox-needs: python
#     Keys: vscbox secret <name> claude-api, openai, openrouter, gemini or xai;
#     the hosts below are those providers' APIs (Anthropic's is in egress.allow
#     already), so a key stored for one of them can be sent.
# vscbox-egress: api.openai.com openrouter.ai generativelanguage.googleapis.com api.x.ai
#RUN PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install aider-chat

# =============================================================================
# Diagnostics
# =============================================================================

# --- Diagnostics — network and process inspection (ping, dig, traceroute, nc, ss, lsof, htop)
# vscbox-stanza: diagnostics
#     Under the default VSCBOX_EGRESS=allowlist, the box has no direct route
#     out and no outside DNS, so ping, dig, traceroute and mtr only reach
#     compose sibling containers (postgres, redis, egress). To debug external
#     hosts through the allowlist, use `curl -v` or
#     `openssl s_client -proxy egress:3128 -connect host:443` (and
#     `vscbox egress <name>` on your Mac); ping/dig/traceroute reach outside
#     hosts only under VSCBOX_EGRESS=open. strace and tcpdump are omitted
#     because containers run without CAP_SYS_PTRACE or CAP_NET_RAW.
#RUN apt-get update && apt-get install -y --no-install-recommends \
#      bind9-dnsutils file htop iproute2 iputils-ping lsof mtr-tiny \
#      netcat-openbsd openssl procps traceroute tree whois \
# && rm -rf /var/lib/apt/lists/*

# Preserve ENV PATH additions (go, rust, kotlin, java-25, or custom stanzas)
# across login shells: Debian's /etc/profile resets PATH before sourcing /etc/profile.d/*.sh.
RUN printf '%s\n' "$PATH" | sed "s/'/'\\\\''/g; 1s/^/export PATH='/; \$s/\$/'/" > /etc/profile.d/vscbox-path.sh

USER coder

# =============================================================================
# Extensions
#
# Declare extensions here rather than installing them by hand in the editor.
# Baked into the image they come back automatically on a rebuild, which is what
# keeps `vscbox reset --hard` cheap enough that you will actually run it when
# something looks wrong. Hand-installed extensions do not survive it.
#
# One thing to know: code-server keeps extensions under /home/coder, and the
# compose file mounts a volume over /home/coder that persists across `up` and
# plain `reset`. Docker copies the image's /home/coder into that volume only
# when the volume is first created. So an extension added to this list shows
# up on the first start of a workspace and after `vscbox reset --hard`; on a
# plain `up` or `reset` the existing volume shadows it. Install it once from
# the editor UI in the meantime, or run `reset --hard`.
#
# Extensions resolve from Open VSX, not Microsoft's marketplace. Most are on
# both; Microsoft's own licensed set (Pylance, C/C++, C# Dev Kit, Copilot, Live
# Share) is not. The README's Limitations table names what to install instead,
# with ids you can paste below.
# =============================================================================

# --- Extensions — baked into the image, so they come back after reset --hard
# vscbox-stanza: extensions
#RUN code-server \
#      --install-extension dbaeumer.vscode-eslint \
#      --install-extension esbenp.prettier-vscode \
#      --install-extension ms-python.python \
#      --install-extension golang.go \
#      --install-extension rust-lang.rust-analyzer
