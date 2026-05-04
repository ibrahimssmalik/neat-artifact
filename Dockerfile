FROM python:3.11-slim

WORKDIR /artifact

COPY . .

RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir -e ".[notebooks]"

CMD ["bash", "reproduce.sh"]
