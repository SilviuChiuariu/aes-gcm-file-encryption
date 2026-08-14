using AlgAesGcm.Utils;
using System;
using System.Drawing;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using System.Runtime.InteropServices;

namespace AlgAesGcm.UI
{
    public partial class MainForm : Form
    {
        [DllImport("Gdi32.dll", EntryPoint = "CreateRoundRectRgn")]
        private static extern IntPtr CreateRoundRectRgn(int nLeftRect, int nTopRect, int nRightRect, int nBottomRect, int nWidthEllipse, int nHeightEllipse);

        public const int WM_NCLBUTTONDOWN = 0xA1;
        public const int HT_CAPTION = 0x2;

        [DllImport("user32.dll")]
        public static extern int SendMessage(IntPtr hWnd, int Msg, int wParam, int lParam);
        [DllImport("user32.dll")]
        public static extern bool ReleaseCapture();

        public MainForm()
        {
            InitializeComponent();

            this.FormBorderStyle = FormBorderStyle.None;   

            this.Region = System.Drawing.Region.FromHrgn(CreateRoundRectRgn(0, 0, Width, Height, 20, 20));

            this.BackColor = Color.White;

            InitializeWebViewAsync();
        }

        private async void InitializeWebViewAsync()
        {
            await webView21.EnsureCoreWebView2Async(null);

            string filePath = Path.Combine(Application.StartupPath, "UI/UI.html");
            if (File.Exists(filePath))
            {
                string macUIHtml = File.ReadAllText(filePath);
                webView21.NavigateToString(macUIHtml);
            }
            else
            {
                MessageBox.Show("Fișierul HTML lipsește!", "Eroare", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }

            webView21.WebMessageReceived += WebView_WebMessageReceived;
        }

        private void WebView_WebMessageReceived(object sender, CoreWebView2WebMessageReceivedEventArgs e)
        {
            string jsonMessage = e.TryGetWebMessageAsString();

            using (JsonDocument doc = JsonDocument.Parse(jsonMessage))
            {
                string command = doc.RootElement.GetProperty("command").GetString();

                if (command == "closeApp")
                {
                    Application.Exit();
                }
                else if (command == "minApp")
                {
                    this.WindowState = FormWindowState.Minimized;
                }
                else if (command == "maxApp")
                {
                    if (this.WindowState == FormWindowState.Normal)
                        this.WindowState = FormWindowState.Maximized;
                    else
                        this.WindowState = FormWindowState.Normal;
                }
                else if (command == "dragApp")
                {
                    ReleaseCapture();
                    SendMessage(Handle, WM_NCLBUTTONDOWN, HT_CAPTION, 0); 
                }
                else if (command == "browse")
                {
                    HandleBrowse();
                }
                else
                {
                    string parola = doc.RootElement.GetProperty("password").GetString();
                    string caleFisier = doc.RootElement.GetProperty("path").GetString();

                    if (command == "encrypt") PerformEncryption(caleFisier, parola);
                    else if (command == "decrypt") PerformDecryption(caleFisier, parola);
                }
            }
        }

        private void UpdateWebStatus(string text, string color)
        {
            webView21.CoreWebView2.ExecuteScriptAsync($"document.getElementById('status-label').innerText = '{text}'; document.getElementById('status-label').style.color = '{color}';");
        }

        private void HandleBrowse()
        {
            using (OpenFileDialog openFileDialog = new OpenFileDialog())
            {
                openFileDialog.Title = "Alege fișierul...";
                openFileDialog.Filter = "Toate fișierele (*.*)|*.*|Fișiere text (*.txt)|*.txt";
                if (openFileDialog.ShowDialog() == DialogResult.OK)
                {
                    string safePath = openFileDialog.FileName.Replace("\\", "\\\\");
                    webView21.CoreWebView2.ExecuteScriptAsync($"document.getElementById('file-path-input').value = '{safePath}';");
                }
            }
        }

        private void PerformEncryption(string filePath, string password)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                UpdateWebStatus("Eroare: Fișier invalid!", "#ff3b30");
                MessageBox.Show("Alege un fișier valid!", "Eroare", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrWhiteSpace(password))
            {
                UpdateWebStatus("Eroare: Lipsă parolă!", "#ff3b30");
                MessageBox.Show("Introdu o parolă validă!", "Eroare", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (filePath.EndsWith(".enc"))
            {
                DialogResult raspuns = MessageBox.Show("Acest fișier pare să fie deja criptat (are extensia .enc).\n\nEști sigur că vrei să îl criptezi încă o dată (dublă-criptare)?", "Atenție!", MessageBoxButtons.YesNo, MessageBoxIcon.Question);

                if (raspuns == DialogResult.No)
                {
                    UpdateWebStatus("Criptare anulată.", "#ff9500"); 
                    return; 
                }
            }

            try
            {
                UpdateWebStatus("A început criptarea datelor! Așteptați...", "#ff9500");
                Application.DoEvents();

                FileHandler fileHandler = new FileHandler();
                string initialOutputFile = filePath + ".enc";
                string outputFile = GetUniqueFilePath(initialOutputFile);
                byte[] key = TransformKeyTo16(password);

                fileHandler.EncryptFile(filePath, outputFile, key);

                UpdateWebStatus("Fișier criptat cu succes!!!", "#28cd41");
                MessageBox.Show("Date securizate cu succes!", "Operațiune reușită", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                UpdateWebStatus("Eroare la criptare!", "#ff3b30");
                MessageBox.Show("Nu a funcționat criptarea: " + ex.Message, "Eroare Ultimatum", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void PerformDecryption(string filePath, string password)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                UpdateWebStatus("Eroare: Fișier invalid!", "#ff3b30");
                MessageBox.Show("Alege un fișier valid!", "Eroare", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrWhiteSpace(password))
            {
                UpdateWebStatus("Eroare: Lipsă parolă!", "#ff3b30");
                MessageBox.Show("Introdu o parolă validă!", "Eroare", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (!filePath.EndsWith(".enc"))
            {
                UpdateWebStatus("Eroare: Fișierul nu e criptat!", "#ff3b30"); 
                MessageBox.Show("Te rog să alegi un fișier criptat valid (care se termină în .enc) pentru a-l decripta!", "Fișier incorect", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                UpdateWebStatus("A început decriptarea datelor! Așteptați...", "#ff9500");
                Application.DoEvents();

                FileHandler fileHandler = new FileHandler();

                string initialOutputFile = filePath + ".rec";
                string outputFile = GetUniqueFilePath(initialOutputFile);

                byte[] key = TransformKeyTo16(password);

                fileHandler.DecryptFile(filePath, outputFile, key);

                UpdateWebStatus("Fișier decriptat cu succes!!!", "#28cd41");
                MessageBox.Show("Date decriptate cu succes!", "Operațiune reușită", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                UpdateWebStatus("Eroare la decriptare!", "#ff3b30");
                MessageBox.Show("Parolă greșită sau fișier corupt: " + ex.Message, "Eroare Ultimatum", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private byte[] TransformKeyTo16(string password)
        {
            byte[] key = new byte[16];
            byte[] bytePassword = Encoding.UTF8.GetBytes(password);
            for (int i = 0; i < 16 && i < bytePassword.Length; i++) key[i] = bytePassword[i];
            return key;
        }

        private string GetUniqueFilePath(string intendedPath)
        {
            if (!File.Exists(intendedPath)) return intendedPath;
            string folder = Path.GetDirectoryName(intendedPath);
            string fileName = Path.GetFileNameWithoutExtension(intendedPath);
            string extension = Path.GetExtension(intendedPath);
            int counter = 1; string newPath;
            do
            {
                newPath = Path.Combine(folder, $"{fileName} ({counter}){extension}");
                counter++;
            } while (File.Exists(newPath));
            return newPath;
        }
    }
}