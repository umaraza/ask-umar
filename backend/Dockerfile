FROM python:3.13-slim
WORKDIR /app
COPY server.py .
RUN useradd --system app && mkdir /data && chown app /data
USER app
EXPOSE 8000
CMD ["python", "-u", "server.py"]
