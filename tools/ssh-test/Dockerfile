# OpenSSH server for the plugin's integration tests.
# openssh-client brings the scp binary the server side of SCP mode runs;
# openssl the tool the server checksums fall back to without sha256sum.
FROM debian:stable-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        openssh-server openssh-client openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash tester \
 && echo 'tester:tester' | chpasswd \
 && useradd -m -s /bin/bash noisy \
 && sed -i '1i echo "Welcome, noisy"' /home/noisy/.bashrc \
 && mkdir -p /opt/nosum/bin \
 && for f in /usr/bin/*; do [ "${f##*/}" = sha256sum ] || ln -s "$f" /opt/nosum/bin/; done \
 && useradd -m -s /bin/bash nosum \
 && sed -i '1i PATH=/opt/nosum/bin:/usr/sbin:/sbin' /home/nosum/.bashrc \
 && useradd -m -s /bin/bash koi8 \
 && sed -i '1i export LANG=ru_RU.KOI8-R' /home/koi8/.bashrc

COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
# systemd 257's OSC 3008 records in interactive shells, without systemd.
COPY 80-osc-context.sh /etc/profile.d/80-osc-context.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
