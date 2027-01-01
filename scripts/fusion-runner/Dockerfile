FROM yanzhen-python-runner:1
USER root
RUN python -m pip install --no-cache-dir --only-binary=:all: fastapi==0.159.1 httpx==0.28.1 pydantic==2.14.1 starlette==1.9.0
USER 65534:65534
