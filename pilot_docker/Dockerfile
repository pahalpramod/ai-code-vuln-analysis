FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/work/home

RUN mkdir -p /app/hidden_tests /input/data
COPY pilot_docker/pilot_runner.py /app/pilot_runner.py
COPY hidden_tests/__init__.py /app/hidden_tests/__init__.py
COPY hidden_tests/our_pilot_security_tests.py /app/hidden_tests/our_pilot_security_tests.py
COPY hidden_tests/outcome_based_pilot_tests.py /app/hidden_tests/outcome_based_pilot_tests.py

WORKDIR /work
USER 65534:65534
ENTRYPOINT ["python3", "/app/pilot_runner.py"]
