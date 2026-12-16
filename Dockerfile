FROM node:24.24.0-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
WORKDIR /app
COPY server.js index.html ./
RUN mkdir /data && chown node:node /data
ENV PORT=3000 DB=/data/groceries.db
USER node
VOLUME /data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:3000/health >/dev/null || exit 1
CMD ["node", "--disable-warning=ExperimentalWarning", "server.js"]
