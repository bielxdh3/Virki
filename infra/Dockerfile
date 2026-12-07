FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4

WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1

COPY package*.json ./
COPY apps/public-site/package*.json ./apps/public-site/
COPY apps/hub/package*.json ./apps/hub/
COPY apps/issuer/package*.json ./apps/issuer/
COPY packages/auth/package*.json ./packages/auth/
COPY packages/database/package*.json ./packages/database/
COPY packages/database/prisma ./packages/database/prisma
COPY packages/database/scripts ./packages/database/scripts
COPY vendor/prisma-config-6.19.3/ ./vendor/prisma-config-6.19.3/
RUN npm ci

COPY . .
RUN npm run prisma:generate

EXPOSE 3000 3001 3003
CMD ["npm", "run", "dev"]
