
FROM eclipse-temurin:21-jdk

WORKDIR /app

COPY . .

RUN javac PriceWiseServer.java

EXPOSE 8080

CMD ["java", "PriceWiseServer"]
