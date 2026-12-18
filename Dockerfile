FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home app && mkdir /data && chown app /data
USER app
ENV PORTCULLIS_DB=/data/portcullis.db
VOLUME /data
EXPOSE 8080
CMD ["portcullis", "serve", "--host", "0.0.0.0"]
