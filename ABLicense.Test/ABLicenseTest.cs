using AB.License.Helpers;
using AB.License.Objects;
using NUnit.Framework;
using System;
using System.IO;
using System.Security.Cryptography;

namespace AB.License.Test
{
    [TestFixture]
    public class ABLicenseTest
    {
        RSACryptoServiceProvider privateKey = null;

        public ABLicenseTest()
        {
            Directory.SetCurrentDirectory(TestContext.CurrentContext.TestDirectory);

            privateKey = ABRSAHelper.GetRSAPrivateKey(File.ReadAllText("private.pem"));
        }

        private XMLLicense GetLicense()
        {
            return new XMLLicense()
            {
                Product = "product",
                ExpirationDate = String.Format("{0:yyyy/MM/dd}", DateTime.Now.AddDays(10)),
                Owner = "owner",
                Meta = new XMLLicenseMeta[]
                {
                    new XMLLicenseMeta()
                    {
                        Key = "1",
                        Value = "one"
                    },
                    new XMLLicenseMeta()
                    {
                        Key = "2",
                        Value = "two"
                    }
                }
            };
        }

        [Test]
        public void LoadLicense_WriteLicense1()
        {
            XMLLicense license = GetLicense();

            Assert.That(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey), Is.EqualTo(true));
            Assert.That(ABLicense.WriteLicense(license, privateKey), Is.EqualTo(true));
            Assert.That(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename), Is.EqualTo(true));
            Assert.That(ABLicense.WriteLicense(license), Is.EqualTo(true));
        }

        [Test]
        public void LoadLicense_LoadLicense_LoadLicenseText1()
        {
            XMLLicense loadedLicense = null;
            XMLLicense license = GetLicense();

            Assert.That(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey), Is.EqualTo(true));

            loadedLicense = ABLicense.LoadLicense(ABLicense.DefaultLicenseFilename, true);
            Assert.That(loadedLicense, Is.Not.Null);
            loadedLicense = ABLicense.LoadLicense(true);
            Assert.That(loadedLicense, Is.Not.Null);

            string licenseText = File.ReadAllText(ABLicense.DefaultLicenseFilename);
            loadedLicense = ABLicense.LoadLicenseText(licenseText, true);
            Assert.That(loadedLicense, Is.Not.Null);

            loadedLicense = ABLicense.LoadLicense("License-error.xml", true);
            Assert.That(loadedLicense, Is.Null);
            loadedLicense = ABLicense.LoadLicense("License-error.xml", false);
            Assert.That(loadedLicense, Is.Not.Null);

            Assert.That(ABLicense.IsLicenseMachineHashValid(loadedLicense), Is.EqualTo(true)); //void hash
            license.MachineHash = ABMachineId.GetIdentifierHash();
            Assert.That(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey), Is.EqualTo(true));
            loadedLicense = ABLicense.LoadLicense(ABLicense.DefaultLicenseFilename, true);
            Assert.That(ABLicense.IsLicenseMachineHashValid(loadedLicense), Is.EqualTo(true));
        }

        [Test]
        public void LoadLicense_HasLicenseSignature_HasLicenseSignatureText1()
        {
            XMLLicense license = GetLicense();

            Assert.That(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey), Is.EqualTo(true));

            Assert.That(ABLicense.HasLicenseSignature(ABLicense.DefaultLicenseFilename), Is.EqualTo(true));
            string licenseText = File.ReadAllText(ABLicense.DefaultLicenseFilename);
            Assert.That(ABLicense.HasLicenseSignatureText(licenseText), Is.EqualTo(true));
        }

        [Test]
        public void LoadLicense_VerifySignature_VerifySignatureText1()
        {
            XMLLicense license = GetLicense();

            Assert.That(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey), Is.EqualTo(true));

            Assert.That(ABLicense.VerifySignature(ABLicense.DefaultLicenseFilename), Is.EqualTo(true));
            string licenseText = File.ReadAllText(ABLicense.DefaultLicenseFilename);
            Assert.That(ABLicense.VerifySignatureText(licenseText), Is.EqualTo(true));
        }

        [Test]
        public void LoadLicense_ValidateLicense1()
        {
            XMLLicense license = GetLicense();
            XMLLicense loadedLicense = null;

            Assert.That(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey), Is.EqualTo(true));

            loadedLicense = ABLicense.LoadLicense(ABLicense.DefaultLicenseFilename, true);
            Assert.That(ABLicense.ValidateLicense("product", loadedLicense), Is.EqualTo(true));
            Assert.That(ABLicense.ValidateLicense("xxx", loadedLicense), Is.EqualTo(false));
        }

        [Test]
        public void LoadLicense_IsLicenseMachineHashValid1()
        {
            XMLLicense license = GetLicense();
            XMLLicense loadedLicense = null;

            Assert.That(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey), Is.EqualTo(true));

            loadedLicense = ABLicense.LoadLicense(ABLicense.DefaultLicenseFilename, true);
            Assert.That(ABLicense.IsLicenseMachineHashValid(loadedLicense), Is.EqualTo(true));
        }

        [Test]
        public void LoadLicense_IsLicenseProduct1()
        {
            XMLLicense license = GetLicense();

            Assert.That(ABLicense.IsLicenseProduct(license.Product, license), Is.EqualTo(true));
            Assert.That(ABLicense.IsLicenseProduct("xxx", license), Is.EqualTo(false));
        }

        [Test]
        public void LoadLicense_IsLicenseExpired1()
        {
            XMLLicense license = GetLicense();

            license.ExpirationDate = String.Format("{0:yyyy/MM/dd}", DateTime.Now.AddDays(1));
            Assert.That(ABLicense.IsLicenseExpired(license), Is.EqualTo(false));
            license.ExpirationDate = String.Format("{0:yyyy/MM/dd}", DateTime.Now.AddDays(-1));
            Assert.That(ABLicense.IsLicenseExpired(license), Is.EqualTo(true));
        }

        [Test]
        public void LoadLicense_Get1()
        {
            XMLLicense license = GetLicense();

            DateTime d = DateTime.Now.AddDays(1);
            license.ExpirationDate = String.Format("{0:yyyy/MM/dd}", d);
            Assert.That(ABLicense.GetLicenseExpirationDate(license).Date.CompareTo(d.Date), Is.EqualTo(0));
            Assert.That(ABLicense.GetLicenseOwner(license), Is.EqualTo(license.Owner));
            Assert.That(ABLicense.GetLicenseMeta(license.Meta[0].Key, license), Is.EqualTo(license.Meta[0].Value));
        }

    }
}
