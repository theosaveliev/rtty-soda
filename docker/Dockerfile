# syntax=docker/dockerfile:1
FROM astral/uv:0.14.0-python3.15-trixie-slim

ENV HOME=/home/app
ENV LANG=en_US.UTF-8
ENV UV_TLS_CA_STORE=bundled

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        locales \
        passwd \
        vim \
    && printf 'en_US.UTF-8 UTF-8\n' > /etc/locale.gen \
    && locale-gen \
    && useradd \
        --uid 1000 \
        --user-group \
        --create-home \
        --home-dir "$HOME" \
        --shell /bin/bash \
        app \
    && install -d "$HOME/.vim" "$HOME/.soda" \
    && chown -R app:app "$HOME" \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /home/app

COPY --chown=app:app pyproject.toml uv.lock README.md ./
COPY --chown=app:app src ./src

COPY --chown=app:app docker/vimrc .vim/vimrc
COPY --chown=app:app docker/museum.env .soda/museum.env
COPY --chown=app:app docker/unset.sh .soda/unset.sh

USER app:app

RUN uv sync --locked --no-dev --extra cli --no-editable \
    && printf '\nset -a\n' >> "$HOME/.bashrc"

ENV PATH="/home/app/.venv/bin:$PATH"

CMD ["/bin/bash"]