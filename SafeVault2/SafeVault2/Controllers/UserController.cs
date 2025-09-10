using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using SafeVault2.Models;
using System.Data.SqlClient;
using BCrypt.Net;

namespace SafeVault2.Controllers
{
    public class UserController : Controller
    {
        private readonly string connectionString = "Server=localhost;Database=SafeVault;Trusted_Connection=True;";

        // REGISTER - GET
        [HttpGet]
        public IActionResult Register()
        {
            return View();
        }

        // REGISTER - POST
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Register(string username, string email, string password)
        {
            string sanitizedUsername = InputValidator.Sanitize(username);
            string sanitizedEmail = InputValidator.Sanitize(email);
            string sanitizedPassword = InputValidator.Sanitize(password);

            if (!InputValidator.IsValidEmail(sanitizedEmail))
            {
                ViewBag.Message = "Invalid email format.";
                return View();
            }

            // Hash the password before saving
            string passwordHash = BCrypt.Net.BCrypt.HashPassword(sanitizedPassword);

            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                string query = "INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES (@username, @email, @passwordHash, @role)";
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@username", sanitizedUsername);
                    cmd.Parameters.AddWithValue("@email", sanitizedEmail);
                    cmd.Parameters.AddWithValue("@passwordHash", passwordHash);
                    cmd.Parameters.AddWithValue("@role", "User"); // default role
                    cmd.ExecuteNonQuery();
                }
            }

            ViewBag.Message = "User registered successfully!";
            return View();
        }

        // LOGIN - GET
        [HttpGet]
        public IActionResult Login()
        {
            return View();
        }

        // LOGIN - POST
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Login(string username, string password)
        {
            string sanitizedUsername = InputValidator.Sanitize(username);

            using (SqlConnection conn = new SqlConnection(connectionString))
            {
                conn.Open();
                string query = "SELECT PasswordHash, Role FROM Users WHERE Username = @username";
                using (SqlCommand cmd = new SqlCommand(query, conn))
                {
                    cmd.Parameters.AddWithValue("@username", sanitizedUsername);
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            string storedHash = reader.GetString(0);
                            string role = reader.GetString(1);

                            if (BCrypt.Net.BCrypt.Verify(password, storedHash))
                            {
                                // Login successful, set session
                                HttpContext.Session.SetString("Username", sanitizedUsername);
                                HttpContext.Session.SetString("Role", role);
                                return RedirectToAction("Dashboard");
                            }
                        }
                    }
                }
            }

            ViewBag.Message = "Invalid username or password";
            return View();
        }

        // DASHBOARD
        public IActionResult Dashboard()
        {
            string username = HttpContext.Session.GetString("Username");
            if (string.IsNullOrEmpty(username))
            {
                return RedirectToAction("Login");
            }

            ViewBag.Username = username;
            return View();
        }

        // LOGOUT
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Logout()
        {
            HttpContext.Session.Clear();
            return RedirectToAction("Login");
        }

        // Admin Dashboard - only accessible to Admin users
        public IActionResult AdminDashboard()
        {
            string role = HttpContext.Session.GetString("Role");

            if (role != "Admin")
            {
                // Redirect non-admin users to standard Dashboard
                return RedirectToAction("Dashboard");
            }

            // Pass username and role to the view
            ViewBag.Username = HttpContext.Session.GetString("Username");
            ViewBag.Role = role;

            return View();
        }


    }
}
