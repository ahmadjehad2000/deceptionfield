FROM python:3.12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends krb5-user \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir "setuptools<81" impacket==0.13.1
COPY krb5.conf /etc/krb5.conf
COPY roast.py /roast.py
RUN sed -i 's/\r$//' /etc/krb5.conf /roast.py
