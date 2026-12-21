# Scenariusz "vulnerable-deps": obraz z JEDNĄ celowo podatną, przypiętą zależnością Pythona.
# Etap budowania instaluje pakiet; obraz końcowy (FROM scratch) zawiera tylko jego pliki,
# więc ewentualne znaleziska pochodzą wyłącznie z tej zależności, a nie z obrazu bazowego.
FROM python:3.13-slim AS build
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-compile --target /deps -r /tmp/requirements.txt

FROM scratch
COPY --from=build /deps /usr/lib/python3/site-packages
COPY requirements.txt /requirements.txt
USER 65532:65532
