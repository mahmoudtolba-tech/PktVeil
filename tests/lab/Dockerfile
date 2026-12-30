# Live-capture lab image (T046 §5): local only, never in CI.
# Base pinned by digest; dependencies come from the hash lock, installed offline
# from a wheel directory at BUILD time; the run installs nothing.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY wheels/ /wheels/
COPY requirements-ci.txt /requirements-ci.txt
RUN python -m pip install --no-cache-dir --no-index --find-links /wheels \
        --require-hashes --no-deps -r /requirements-ci.txt \
    && rm -rf /wheels /requirements-ci.txt
