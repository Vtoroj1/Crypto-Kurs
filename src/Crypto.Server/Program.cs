var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/health", () => Results.Ok(new
{
    status = "ok",
    application = "Crypto.Server",
    message = "Серверный каркас запущен. API курсового проекта будет добавлено на следующих этапах."
}));

app.Run();

public partial class Program { }
