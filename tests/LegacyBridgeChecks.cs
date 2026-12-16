using System;
using System.Reflection;
using System.Text;
using Intesi.PKBox.Client;
using TrustService.LegacyBridge;
class LegacyBridgeChecks
{
    static void Main()
    {
        var box = new PKBox();
        box.setTimeout(1000);
        new Envelope().init(box);
        new XMLEnvelope().init(box);
        if (System.Net.ServicePointManager.CertificatePolicy != null)
            Console.WriteLine("SDK accepts invalid TLS certificate: " + System.Net.ServicePointManager.CertificatePolicy.CheckValidationResult(null, null, null, 1));
        Console.WriteLine("PASS SDK initializes under .NET Framework");
        var check = typeof(VerifyHandler).GetMethod("ValidateXml", BindingFlags.NonPublic | BindingFlags.Static);
        check.Invoke(null, new object[] { Encoding.UTF8.GetBytes("<root/>") });
        Reject(check, "<!DOCTYPE root [<!ENTITY x SYSTEM 'file:///C:/secret'>]><root>&x;</root>");
        Reject(check, "<Reference xmlns='http://www.w3.org/2000/09/xmldsig#' URI='https://example.com/'/>");
        Reject(check, "<Transform xmlns='http://www.w3.org/2000/09/xmldsig#' Algorithm='http://www.w3.org/TR/1999/REC-xslt-19991116'/>");
        Console.WriteLine("PASS XML guards reject DTD, external references and XSLT");
    }
    static void Reject(MethodInfo check, string value)
    {
        try { check.Invoke(null, new object[] { Encoding.UTF8.GetBytes(value) }); }
        catch (TargetInvocationException) { return; }
        throw new Exception("Unsafe XML accepted");
    }
}
