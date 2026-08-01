# Team SPA → Spring static resources, then package the server JAR.
FROM node:22-alpine AS ui
WORKDIR /src
COPY vulnscan-ui ./vulnscan-ui
RUN mkdir -p vulnscan-server/src/main/resources/static
WORKDIR /src/vulnscan-ui
RUN npm ci || npm install
RUN npm run build

FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY . .
COPY --from=ui /src/vulnscan-server/src/main/resources/static ./vulnscan-server/src/main/resources/static
# UI already built in the node stage; skip frontend-maven-plugin download
RUN mvn -q -DskipTests -DskipUi=true package

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /src/vulnscan-server/target/vulnscan-server-*.jar /app/server.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/server.jar"]
