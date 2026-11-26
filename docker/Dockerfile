FROM rockylinux:9

ARG DEFAULT_SHELL=/bin/bash

RUN groupadd -g 1000 user \
    && useradd -u 1000 -g 1000 -m -d /home/user -s "${DEFAULT_SHELL}" user

RUN passwd -d root
RUN echo "user ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
RUN echo "Defaults	env_keep += \"PYTHONPATH\"" >> /etc/sudoers

# Leave empty for the current stable RPMs, or pass e.g. --build-arg SENSU_VERSION=6.15.0.
ARG SENSU_VERSION=""
RUN dnf -y install ca-certificates curl-minimal python3 python3-requests procps-ng iproute less \
    && curl --fail --show-error --location \
       'https://packagecloud.io/install/repositories/sensu/stable/config_file.repo?os=el&dist=9&source=script' \
       --output /etc/yum.repos.d/sensu.repo \
    && mkdir -p /etc/init.d \
    && dnf -y install "sensu-go-backend${SENSU_VERSION:+-${SENSU_VERSION}}" \
       "sensu-go-agent${SENSU_VERSION:+-${SENSU_VERSION}}" \
       "sensu-go-cli${SENSU_VERSION:+-${SENSU_VERSION}}" \
    && dnf clean all

WORKDIR /workspace
COPY modules/ /workspace/modules/
COPY exec/ /workspace/exec/
COPY tests/ /workspace/tests/
COPY docker/ /workspace/docker/
RUN mkdir -p /opt/scg-source /var/log/argo-scg /etc/argo-scg /var/lib/scg-dev \
    && ln -s /workspace/modules /opt/scg-source/argo_scg \
    && for script in /workspace/exec/*; do \
         name=$(basename "$script"); \
         printf '#!/bin/sh\nexec python3 "/workspace/exec/%s" "$@"\n' "$name" > "/usr/local/bin/$name"; \
         chmod +x "/usr/local/bin/$name"; \
       done

ENV PYTHONPATH=/opt/scg-source \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

EXPOSE 3000 8080 8081
HEALTHCHECK --interval=10s --timeout=5s --start-period=120s --retries=6 \
    CMD ["python3", "/workspace/docker/healthcheck.py"]
ENTRYPOINT ["python3", "/workspace/docker/start.py"]
