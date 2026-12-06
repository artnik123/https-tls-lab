FROM python:3.12-slim
WORKDIR /portfolio
COPY https_lab https_lab
CMD ["python", "-m", "https_lab.server", "--host", "0.0.0.0", "--certs", "/certs"]
