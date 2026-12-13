FROM rockylinux:9

ARG USER_SHELL=/bin/bash

RUN groupadd -g 1000 user \
    && useradd -u 1000 -g 1000 -m -d /home/user -s "${USER_SHELL}" user

RUN dnf -y install epel-release rocky-repos && \
    dnf -y install \
      ack \
      acl \
      ca-certificates \
      ctags \
      curl-minimal \
      git \
      glibc-all-langpacks \
      iproute \
      less \
      make \
      mc \
      net-tools \
      passwd \
      procps-ng \
      python3 \
      python3-build \
      python3-devel \
      python3-installer \
      python3-pip \
      python3-requests \
      python3-rpm-generators \
      python3-setuptools \
      python3-toml \
      python3.12 \
      rpmdevtools \
      sudo \
      the_silver_searcher \
      tmux \
      vifm \
      vim \
      wget \
      yum-utils \
      zsh

RUN passwd -d root
RUN echo "user ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
RUN echo "Defaults	env_keep += \"PYTHONPATH\"" >> /etc/sudoers
RUN sudo chmod 0400 /etc/shadow

RUN sudo python3.12 -m venv /opt/poetry-tool/
RUN sudo sh -c '\
  . /opt/poetry-tool/bin/activate \
  && pip install -U pip \
  && pip install -U setuptools \
  && pip install -U poetry==2.*'
RUN sudo ln -s /opt/poetry-tool/bin/poetry /usr/local/bin/
WORKDIR /home/user

ARG DOTFILES=false
RUN --mount=type=bind,source=docker/chezmoi-config-apply.sh,target=/tmp/chezmoi-config-apply.sh \
    if [ "${DOTFILES}" = "true" ]; then \
      curl -sfL https://git.io/chezmoi -o /tmp/chezmoi-install.sh \
      && sh /tmp/chezmoi-install.sh \
      && rm /tmp/chezmoi-install.sh \
      && cp /tmp/chezmoi-config-apply.sh /home/user/chezmoi-config-apply.sh; \
    fi

# Leave empty for the current stable RPMs, or pass e.g. --build-arg SENSU_VERSION=6.15.0.
ARG SENSU_VERSION=""
RUN curl --fail --show-error --location \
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
RUN mkdir -p /opt/scg-install /var/log/argo-scg /etc/argo-scg /var/lib/scg-dev \
    && ln -s /workspace/modules /opt/scg-install/argo_scg \
    && for script in /workspace/exec/*; do \
         name=$(basename "$script"); \
         printf '#!/bin/sh\nexec python3 "/workspace/exec/%s" "$@"\n' "$name" > "/usr/local/bin/$name"; \
         chmod +x "/usr/local/bin/$name"; \
       done

RUN sudo python3.9 -m venv /opt/argo-scg/
RUN sudo sh -c '\
  . /opt/argo-scg/bin/activate \
  && pip install -U pip'
RUN chown user:user -R /opt/argo-scg /var/log/argo-scg /etc/argo-scg

ENV PYTHONPATH=/opt/scg-install \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/argo-scg/bin/

WORKDIR /home/user

EXPOSE 3000 8080 8081
ENTRYPOINT ["python3", "/workspace/docker/start.py"]
