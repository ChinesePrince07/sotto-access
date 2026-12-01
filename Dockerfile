FROM eclipse-temurin:25-jre-noble@sha256:e7c82c0971967388515e64f063e4dd5a162c5250991ba514a3f33d2146037185
WORKDIR /opt/sotto-access
COPY LICENSE NOTICE ./
COPY target/sotto-access-*.jar app.jar
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/opt/sotto-access/app.jar"]
