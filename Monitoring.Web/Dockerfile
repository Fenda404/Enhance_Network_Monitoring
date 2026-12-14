FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS runtime
WORKDIR /app
COPY publish/ .
ENV ASPNETCORE_URLS=http://0.0.0.0:5173
EXPOSE 5173
ENTRYPOINT ["dotnet", "Monitoring.Web.dll"]
