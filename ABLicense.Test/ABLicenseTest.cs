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

            Assert.IsTrue(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey));
            Assert.IsTrue(ABLicense.WriteLicense(license, privateKey));
            Assert.IsTrue(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename));
            Assert.IsTrue(ABLicense.WriteLicense(license));
        }

        [Test]
        public void LoadLicense_LoadLicense_LoadLicenseText1()
        {
            XMLLicense loadedLicense = null;
            XMLLicense license = GetLicense();

            Assert.IsTrue(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey));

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

            Assert.IsTrue(ABLicense.IsLicenseMachineHashValid(loadedLicense)); //void hash
            license.MachineHash = ABMachineId.GetIdentifierHash();
            Assert.IsTrue(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey));
            loadedLicense = ABLicense.LoadLicense(ABLicense.DefaultLicenseFilename, true);
            Assert.IsTrue(ABLicense.IsLicenseMachineHashValid(loadedLicense));
        }

        [Test]
        public void LoadLicense_HasLicenseSignature_HasLicenseSignatureText1()
        {
            XMLLicense license = GetLicense();

            Assert.IsTrue(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey));

            Assert.IsTrue(ABLicense.HasLicenseSignature(ABLicense.DefaultLicenseFilename));
            string licenseText = File.ReadAllText(ABLicense.DefaultLicenseFilename);
            Assert.IsTrue(ABLicense.HasLicenseSignatureText(licenseText));
        }

        [Test]
        public void LoadLicense_VerifySignature_VerifySignatureText1()
        {
            XMLLicense license = GetLicense();

            Assert.IsTrue(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey));

            Assert.IsTrue(ABLicense.VerifySignature(ABLicense.DefaultLicenseFilename));
            string licenseText = File.ReadAllText(ABLicense.DefaultLicenseFilename);
            Assert.IsTrue(ABLicense.VerifySignatureText(licenseText));
        }

        [Test]
        public void LoadLicense_ValidateLicense1()
        {
            XMLLicense license = GetLicense();
            XMLLicense loadedLicense = null;

            Assert.IsTrue(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey));

            loadedLicense = ABLicense.LoadLicense(ABLicense.DefaultLicenseFilename, true);
            Assert.IsTrue(ABLicense.ValidateLicense("product", loadedLicense));
            Assert.IsFalse(ABLicense.ValidateLicense("xxx", loadedLicense));
        }

        [Test]
        public void LoadLicense_IsLicenseMachineHashValid1()
        {
            XMLLicense license = GetLicense();
            XMLLicense loadedLicense = null;

            Assert.IsTrue(ABLicense.WriteLicense(license, ABLicense.DefaultLicenseFilename, privateKey));

            loadedLicense = ABLicense.LoadLicense(ABLicense.DefaultLicenseFilename, true);
            Assert.IsTrue(ABLicense.IsLicenseMachineHashValid(loadedLicense));
        }

        [Test]
        public void LoadLicense_IsLicenseProduct1()
        {
            XMLLicense license = GetLicense();

            Assert.IsTrue(ABLicense.IsLicenseProduct(license.Product, license));
            Assert.IsFalse(ABLicense.IsLicenseProduct("xxx", license));
        }

        [Test]
        public void LoadLicense_IsLicenseExpired1()
        {
            XMLLicense license = GetLicense();

            license.ExpirationDate = String.Format("{0:yyyy/MM/dd}", DateTime.Now.AddDays(1));
            Assert.IsFalse(ABLicense.IsLicenseExpired(license));
            license.ExpirationDate = String.Format("{0:yyyy/MM/dd}", DateTime.Now.AddDays(-1));
            Assert.IsTrue(ABLicense.IsLicenseExpired(license));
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
