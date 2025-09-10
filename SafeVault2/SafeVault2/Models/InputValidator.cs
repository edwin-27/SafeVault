using System.Text.RegularExpressions;
using System.Net;

namespace SafeVault2.Models
{
    public static class InputValidator
    {
        public static string Sanitize(string input, int maxLength = 100)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Trim input
            string sanitized = input.Trim();

            // Limit length
            if (sanitized.Length > maxLength)
                sanitized = sanitized.Substring(0, maxLength);

            // Encode HTML
            sanitized = WebUtility.HtmlEncode(sanitized);

            return sanitized;
        }

        public static bool IsValidEmail(string email)
        {
            return Regex.IsMatch(email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$");
        }
    }
}
