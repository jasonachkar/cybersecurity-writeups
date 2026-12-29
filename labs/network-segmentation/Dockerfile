FROM alpine:3.21
RUN apk add --no-cache iproute2 iptables python3
COPY lab.py /lab.py
ENTRYPOINT ["python3", "/lab.py"]
