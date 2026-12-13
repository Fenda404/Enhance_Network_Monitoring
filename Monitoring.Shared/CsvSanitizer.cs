namespace Monitoring.Shared;

public static class CsvSanitizer
{
    public static string EscapeCell(string? value)
    {
        string s = value ?? string.Empty;
        string trimmedStart = s.TrimStart();
        if (trimmedStart.Length > 0 &&
            (trimmedStart[0] is '=' or '+' or '-' or '@' or '\t' or '\r'))
        {
            s = "'" + s;
        }

        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }
}
