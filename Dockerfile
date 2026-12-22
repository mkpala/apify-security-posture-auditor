FROM python:3.13-slim

WORKDIR /app

RUN groupadd --system actor && useradd --system --gid actor actor

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
RUN chown -R actor:actor /app

USER actor

CMD ["python", "-m", "src.main"]
