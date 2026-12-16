using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Web;
using System.Web.Script.Serialization;
using System.Xml;
using Intesi.PKBox.Client;

namespace TrustService.LegacyBridge
{
    // Build for .NET Framework and host under IIS HTTPS on a restricted internal network.
    public sealed class VerifyHandler : IHttpHandler
    {
        public bool IsReusable { get { return false; } }
        public void ProcessRequest(HttpContext context)
        {
            context.Response.ContentType = "application/json";
            context.Response.Cache.SetCacheability(HttpCacheability.NoCache);
            context.Response.Cache.SetNoStore();
            if (!context.Request.IsSecureConnection) { context.Response.StatusCode = 403; return; }
            if (context.Request.HttpMethod != "POST") { context.Response.StatusCode = 405; return; }
            var token = Environment.GetEnvironmentVariable("TRUSTSERVICE_BRIDGE_TOKEN");
            if (String.IsNullOrEmpty(token) || token.Length < 32) { context.Response.StatusCode = 503; return; }
            var authorization = context.Request.Headers["Authorization"] ?? "";
            if (!Same(authorization, "Bearer " + token)) { context.Response.StatusCode = 401; return; }
            if (context.Request.ContentLength > 24 * 1024 * 1024) { context.Response.StatusCode = 413; return; }
            try
            {
                string json;
                using (var reader = new StreamReader(context.Request.InputStream))
                {
                    var text = new StringBuilder();
                    var chars = new char[8192];
                    int count;
                    while ((count = reader.Read(chars, 0, chars.Length)) != 0)
                    {
                        if (text.Length + count > 24 * 1024 * 1024) { context.Response.StatusCode = 413; return; }
                        text.Append(chars, 0, count);
                    }
                    json = text.ToString();
                }
                var serializer = new JavaScriptSerializer { MaxJsonLength = 24 * 1024 * 1024, RecursionLimit = 16 };
                var input = serializer.Deserialize<VerifyInput>(json);
                if (input == null || (input.format != "CAdES" && input.format != "PAdES" && input.format != "XAdES"))
                { context.Response.StatusCode = 400; return; }
                var signature = Convert.FromBase64String(input.signatureBase64);
                var document = input.documentBase64 == null ? null : Convert.FromBase64String(input.documentBase64);
                if (signature.Length == 0 || (input.format == "PAdES" && document != null))
                { context.Response.StatusCode = 400; return; }
                if (input.format == "XAdES") ValidateXml(signature);
                Uri server;
                if (!Uri.TryCreate(Environment.GetEnvironmentVariable("TRUSTSERVICE_PKBOX_URL"), UriKind.Absolute, out server)
                    || server.Scheme != "https" || server.UserInfo.Length != 0)
                { context.Response.StatusCode = 503; return; }
                var box = new PKBox();
                box.setTimeout(15000);
                box.addServer(server.AbsoluteUri, null, null, null);
                var signers = new List<ISigner>();
                byte[] content = new byte[0];
                int invalid;
                if (input.format == "XAdES")
                {
                    var xml = new XMLEnvelope();
                    xml.init(box);
                    var result = xml.xmlverify(signature, document, DateTime.Now);
                    invalid = result.getInvalidSignCount();
                    if (result.getSignerCount() > 100) throw new FormatException();
                    for (int i = 0; i < result.getSignerCount(); i++) signers.Add(result.getSigner(i));
                }
                else
                {
                    var envelope = new Envelope();
                    envelope.init(box);
                    var result = input.format == "PAdES" ? envelope.pdfverify(signature) : envelope.verify(signature, document);
                    invalid = result.getInvalidSignCount();
                    if (input.format == "CAdES") content = result.getData();
                    if (result.getSignerCount() > 100) throw new FormatException();
                    for (int i = 0; i < result.getSignerCount(); i++) signers.Add(result.getSigner(i));
                }
                var certificates = new List<string>();
                bool valid = invalid == 0 && signers.Count > 0;
                foreach (var signer in signers)
                {
                    if (signer.getCertificateStatus() != 0) valid = false;
                    var raw = signer.getCertificateValue();
                    using (var cert = new X509Certificate2(raw))
                    using (var chain = new X509Chain())
                    {
                        chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain;
                        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
                        if (!chain.Build(cert)) valid = false;
                    }
                    certificates.Add(Convert.ToBase64String(raw));
                }
                context.Response.Write(serializer.Serialize(new {
                    valid = valid,
                    contentBase64 = valid ? Convert.ToBase64String(content ?? new byte[0]) : "",
                    certificatesBase64 = valid ? certificates.ToArray() : new string[0]
                }));
            }
            catch (Exception ex)
            {
                context.Response.StatusCode = ex is FormatException || ex is ArgumentException || ex is XmlException ? 400 : 503;
                context.Response.Write("{\"error\":\"VERIFICATION_UNAVAILABLE\"}");
            }
        }

        private static bool Same(string actual, string expected)
        {
            using (var hash = SHA256.Create())
            {
                var a = hash.ComputeHash(Encoding.UTF8.GetBytes(actual));
                var b = hash.ComputeHash(Encoding.UTF8.GetBytes(expected));
                int difference = 0;
                for (int i = 0; i < a.Length; i++) difference |= a[i] ^ b[i];
                return difference == 0;
            }
        }

        private static void ValidateXml(byte[] data)
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 16 * 1024 * 1024 };
            using (var stream = new MemoryStream(data))
            using (var reader = XmlReader.Create(stream, settings))
            {
                while (reader.Read())
                {
                    if (reader.NodeType != XmlNodeType.Element) continue;
                    if (reader.NamespaceURI == "http://www.w3.org/2001/XInclude") throw new FormatException();
                    if (reader.NamespaceURI != "http://www.w3.org/2000/09/xmldsig#") continue;
                    if (reader.LocalName == "Reference" || reader.LocalName == "RetrievalMethod")
                    {
                        var uri = reader.GetAttribute("URI") ?? "";
                        if (uri.Length > 0 && !uri.StartsWith("#", StringComparison.Ordinal)) throw new FormatException();
                    }
                    if (reader.LocalName == "Transform")
                    {
                        var algorithm = reader.GetAttribute("Algorithm");
                        if (algorithm != "http://www.w3.org/2000/09/xmldsig#enveloped-signature" &&
                            algorithm != "http://www.w3.org/2000/09/xmldsig#base64" &&
                            algorithm != "http://www.w3.org/TR/2001/REC-xml-c14n-20010315" &&
                            algorithm != "http://www.w3.org/2001/10/xml-exc-c14n#") throw new FormatException();
                    }
                }
            }
        }
        public sealed class VerifyInput
        {
            public string format { get; set; }
            public string signatureBase64 { get; set; }
            public string documentBase64 { get; set; }
        }
    }
}
