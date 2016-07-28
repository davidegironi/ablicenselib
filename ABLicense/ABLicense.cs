#region License
// Copyright (c) 2014 AvioBrain
//                    Davide Gironi
//
// Please refer to LICENSE file for licensing information.
#endregion

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Xml;
using System.Xml.Serialization;
using AB.License.Helpers;
using AB.License.Objects;

namespace AB.License
{
    public class ABLicense
    {
        /// <summary>
        /// Current loaded license
        /// </summary>
        public XMLLicense CurrentLicense { get; private set; }

        /// <summary>
        /// Default license filename
        /// </summary>
        public const string DefaultLicenseFilename = "License.xml";

        /// <summary>
        /// Default public key (PEM format, Base64 Encoded)
        /// </summary>
        private const string PublicKey = @"LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlHZk1BMEdDU3FHU0liM0RRRUJBUVVBQTRHTkFEQ0JpUUtCZ1FEZmlMV1hRNGtCVDVmQkF0cjluUVNMRHByVAprV2g5OVVBdzBjcFp5cWlEdnQrUkxOL1pxV2JEU2crZmpGZnJ1MkUxbnd0SVdqZElBeXZqc0QvS0xoVGVvQ1R1ClBzaW01NjFNeHNQa2Z3dXNaQjZGZ2R2UVJYUFN3UE03SEMyOUtmbS9kcnVmMkVVREd2VTVBMHZqempzR3NiSXgKeEhKdnY3RUhnK1JPNFVNRmxRSURBUUFCCi0tLS0tRU5EIFBVQkxJQyBLRVktLS0tLQo=";

        /// <summary>
        /// Load a license XML from the path provided, check signature
        /// </summary>
        /// <param name="licenseXMLFolderPath"></param>
        public ABLicense(string licenseXMLFolderPath)
        {
            LoadToCurrentLicense(licenseXMLFolderPath, true);
        }

        /// <summary>
        /// Load a license XML file from the current path
        /// </summary>
        public ABLicense()
            : this(DefaultLicenseFilename)
        { }
        
        /// <summary>
        /// Write a license, sign it if a key is provided
        /// </summary>
        /// <param name="license"></param>
        /// <param name="licenseFilename"></param>
        /// <param name="rsaKey"></param>
        /// <returns></returns>
        public static bool WriteLicense(XMLLicense license, string licenseFilename, RSACryptoServiceProvider rsaKey)
        {
            try
            {
                //serialize to memory output and load the xml document
                XmlSerializer serializer = new XmlSerializer(typeof(XMLLicense));
                MemoryStream memStream = new MemoryStream();
                serializer.Serialize(memStream, license);
                memStream.Seek(0, SeekOrigin.Begin);
                XmlDocument xmlDoc = new XmlDocument();
                xmlDoc.Load(memStream);
                memStream.Close();

                if (rsaKey != null)
                {
                    //sign docuement
                    ABXMLRSASignHelper.SignXml(rsaKey, ref xmlDoc);
                }

                //save the document
                Stream outputStream = new FileStream(licenseFilename, FileMode.Create);
                XmlWriterSettings writerSettings = new XmlWriterSettings();
                writerSettings.Indent = true;
                writerSettings.IndentChars = "\t";
                XmlWriter writer = XmlWriter.Create(outputStream, writerSettings);
                xmlDoc.Save(writer);
                writer.Close();
                outputStream.Close();
            }
            catch
            {
                return false;
            }

            return true;
        }

        /// <summary>
        /// Write a license, sign it if a key is provided, use default license filename
        /// </summary>
        /// <param name="license"></param>
        /// <param name="rsaKey"></param>
        /// <returns></returns>
        public static bool WriteLicense(XMLLicense license, RSACryptoServiceProvider rsaKey)
        {
            return WriteLicense(license, DefaultLicenseFilename, rsaKey);
        }

        /// <summary>
        /// Write a license, don't sign it
        /// </summary>
        /// <param name="license"></param>
        /// <param name="licenseFilename"></param>
        /// <returns></returns>
        public static bool WriteLicense(XMLLicense license, string licenseFilename)
        {
            return WriteLicense(license, licenseFilename, null);
        }

        /// <summary>
        /// Write a license, don't sign it, use default license filename
        /// </summary>
        /// <param name="license"></param>
        /// <returns></returns>
        public static bool WriteLicense(XMLLicense license)
        {
            return WriteLicense(license, DefaultLicenseFilename, null);
        }

        /// <summary>
        /// Write the current loaded license, sign it if a key is provided
        /// </summary>
        /// <param name="licenseFilename"></param>
        /// <param name="rsaKey"></param>
        /// <returns></returns>
        public bool WriteCurrentLicense(string licenseFilename, RSACryptoServiceProvider rsaKey)
        {
            return WriteLicense(CurrentLicense, licenseFilename, rsaKey);
        }

        /// <summary>
        /// Write the current loaded license, sign it if a key is provided, use default license filename
        /// </summary>
        /// <param name="licenseFilename"></param>
        /// <param name="rsaKey"></param>
        /// <returns></returns>
        public bool WriteCurrentLicense(RSACryptoServiceProvider rsaKey)
        {
            return WriteCurrentLicense(DefaultLicenseFilename, rsaKey);
        }

        /// <summary>
        /// Write the current loaded license, don't sign it
        /// </summary>
        /// <param name="licenseFilename"></param>
        /// <returns></returns>
        public bool WriteCurrentLicense(string licenseFilename)
        {
            return WriteCurrentLicense(licenseFilename, null);
        }

        /// <summary>
        /// Write the current loaded license, don't sign it, use default license filename
        /// </summary>
        /// <returns></returns>
        public bool WriteCurrentLicense()
        {
            return WriteCurrentLicense(DefaultLicenseFilename, null);
        }

        /// <summary>
        /// Load a license
        /// </summary>
        /// <param name="xmlDoc"></param>
        /// <param name="xmlContent"></param>
        /// <param name="checkSignature"></param>
        /// <returns></returns>
        private static XMLLicense LoadLicense(XmlDocument xmlDoc, string xmlContent, bool checkSignature)
        {
            XMLLicense ret = null;

            try
            {
                //get public key (decode to PEM format Base64 encoded)
                RSACryptoServiceProvider rsaKey = ABRSAHelper.GetRSAPublicKey(System.Text.ASCIIEncoding.ASCII.GetString(System.Convert.FromBase64String(PublicKey)));

                bool dodeserialize = false;

                //check signature if requested
                if (checkSignature)
                {
                    if (ABXMLRSASignHelper.VerifyXml(rsaKey, xmlDoc))
                        dodeserialize = true;

                }
                else
                    dodeserialize = true;

                if (dodeserialize)
                {
                    // deserialze
                    XmlSerializer serializer = new XmlSerializer(typeof(XMLLicense));
                    ret = (XMLLicense)serializer.Deserialize(new StringReader(xmlContent));
                }
            }
            catch
            { }

            return ret;
        }

        /// <summary>
        /// Load a license text, eventually check signature 
        /// </summary>
        /// <param name="licenseText"></param>
        /// <param name="checkSignature"></param>
        /// <returns></returns>
        public static XMLLicense LoadLicenseText(string licenseText, bool checkSignature)
        {
            XMLLicense ret = null;

            try
            {
                //load the xml
                XmlDocument xmlDoc = new XmlDocument();
                xmlDoc.LoadXml(licenseText);
                
                //try to load license
                ret = LoadLicense(xmlDoc, licenseText, checkSignature);
            }
            catch { }

            return ret;
        }

        /// <summary>
        /// Load a license file, eventually check signature
        /// </summary>
        /// <param name="licenseFilename"></param>
        /// <param name="checkSignature"></param>
        /// <returns></returns>
        public static XMLLicense LoadLicense(string licenseFilename, bool checkSignature)
        {
            XMLLicense ret = null;

            try
            {
                //read from file
                string xmlContent = File.ReadAllText(licenseFilename);

                //try to load license
                ret = LoadLicenseText(xmlContent, checkSignature);
            }
            catch { }

            return ret;
        }

        /// <summary>
        /// Load a license file, eventually check signature, use default license filename
        /// </summary>
        /// <param name="checkSignature"></param>
        /// <returns></returns>
        public static XMLLicense LoadLicense(bool checkSignature)
        {
            return LoadLicense(DefaultLicenseFilename, checkSignature);
        }

        /// <summary>
        /// Load a license text, eventually check signature, use default license filename
        /// </summary>
        /// <param name="licenseText"></param>
        /// <param name="checkSignature"></param>
        /// <returns></returns>
        public bool LoadToCurrentLicenseText(string licenseText, bool checkSignature)
        {
            XMLLicense license = LoadLicenseText(licenseText, checkSignature);
            if (license != null)
                CurrentLicense = license;
            return (CurrentLicense != null ? true : false);
        }

        /// <summary>
        /// Load a license file as current license, eventually check signature
        /// </summary>
        /// <param name="licenseFilename"></param>
        /// <param name="checkSignature"></param>
        /// <returns></returns>
        public bool LoadToCurrentLicense(string licenseFilename, bool checkSignature)
        {
            XMLLicense license = LoadLicense(licenseFilename, checkSignature);
            if(license != null)
                CurrentLicense = license;
            return (CurrentLicense != null ? true : false);
        }

        /// <summary>
        /// Load a license file as current license, eventually check signature, use default license filename
        /// </summary>
        /// <param name="checkSignature"></param>
        /// <returns></returns>
        public bool LoadToCurrentLicense(bool checkSignature)
        {
            return LoadToCurrentLicense(DefaultLicenseFilename, checkSignature);
        }

        /// <summary>
        /// Check if a license text has signature
        /// </summary>
        /// <param name="licenseText"></param>
        /// <returns></returns>
        public static bool HasLicenseSignatureText(string licenseText)
        {
            bool ret = false;

            try
            {
                //load the xml
                XmlDocument xmlDoc = new XmlDocument();
                xmlDoc.LoadXml(licenseText);

                ret = ABXMLRSASignHelper.HasSignature(xmlDoc);
            }
            catch { }

            return ret;
        }

        /// <summary>
        /// Check if a license has signature
        /// </summary>
        /// <param name="licenseFilename"></param>
        /// <returns></returns>
        public static bool HasLicenseSignature(string licenseFilename)
        {
            bool ret = false;

            try
            {
                //load the xml
                XmlDocument xmlDoc = new XmlDocument();
                xmlDoc.Load(licenseFilename);

                ret = ABXMLRSASignHelper.HasSignature(xmlDoc);
            }
            catch { }

            return ret;
        }

        /// <summary>
        /// Check if a license has signature, use default license filename
        /// </summary>
        /// <returns></returns>
        public bool HasLicenseSignature()
        {
            return HasLicenseSignature(DefaultLicenseFilename);
        }

        /// <summary>
        /// Verify a signature
        /// </summary>
        /// <param name="xmlDoc"></param>
        /// <returns></returns>
        private static bool VerifySignature(XmlDocument xmlDoc)
        {
            bool ret = false;
            try
            {
                //get public key (decode to PEM format Base64 encoded)
                RSACryptoServiceProvider rsaKey = ABRSAHelper.GetRSAPublicKey(System.Text.ASCIIEncoding.ASCII.GetString(System.Convert.FromBase64String(PublicKey)));

                if (ABXMLRSASignHelper.VerifyXml(rsaKey, xmlDoc))
                    ret = true;
            }
            catch { }
            return ret;
        }

        /// <summary>
        /// Check if a license text has a valid signature
        /// </summary>
        /// <param name="licenseText"></param>
        /// <returns></returns>
        public static bool VerifySignatureText(string licenseText)
        {
            bool ret = false;

            try
            {
                //load the xml
                XmlDocument xmlDoc = new XmlDocument();
                xmlDoc.LoadXml(licenseText);

                if(VerifySignature(xmlDoc))
                    ret = true;
            }
            catch { }

            return ret;
        }

        /// <summary>
        /// Check if a license has a valid signature
        /// </summary>
        /// <param name="licenseFilename"></param>
        /// <returns></returns>
        public static bool VerifySignature(string licenseFilename)
        {
            bool ret = false;

            try
            {
                //load the xml
                XmlDocument xmlDoc = new XmlDocument();
                xmlDoc.Load(licenseFilename);

                if (VerifySignature(xmlDoc))
                    ret = true;
            }
            catch { }

            return ret;
        }

        /// <summary>
        /// Check if a license has a valid signature, use default license filename
        /// </summary>
        /// <returns></returns>
        public bool VerifySignature()
        {
            return VerifySignature(DefaultLicenseFilename);
        }

        /// <summary>
        /// Validate a license for a product
        /// </summary>
        /// <param name="product"></param>
        /// <param name="license"></param>
        /// <returns></returns>
        public static bool ValidateLicense(string product, XMLLicense license)
        {
            //check product
            if (!IsLicenseProduct(product, license))
                return false;

            //check expiration date
            if (IsLicenseExpired(license))
                return false;

            //check machinehash
            if (!IsLicenseMachineHashValid(license))
                return false;

            return true;
        }

        /// <summary>
        /// Validate the current license for a product
        /// </summary>
        /// <param name="product"></param>
        /// <returns></returns>
        public bool ValidateCurrentLicense(string product)
        {
            if(!ValidateLicense(product, CurrentLicense))
            {
                CurrentLicense = null;
                return false;
            }
            else
                return true;
        }

        /// <summary>
        /// Check if a license machine hash is valid
        /// </summary>
        /// <param name="license"></param>
        public static bool IsLicenseMachineHashValid(XMLLicense license)
        {
            if (license == null)
                return true;

            try
            {
                if (!String.IsNullOrEmpty(license.MachineHash))
                {
                    if (license.MachineHash.Trim().CompareTo(ABMachineId.GetIdentifierHash()) != 0)
                    {
                        return false;
                    }
                }
            }
            catch
            {
                return true;
            }

            return true;
        }

        /// <summary>
        /// Check if the current license machine hash is valid
        /// </summary>
        /// <returns></returns>
        public bool IsCurrentLicenseMachineHashValid()
        {
            return IsLicenseMachineHashValid(CurrentLicense);
        }

        /// <summary>
        /// Check if a license is expired
        /// </summary>
        /// <param name="license"></param>
        public static bool IsLicenseExpired(XMLLicense license)
        {
            if (license == null)
                return true;

            try
            {
                DateTime licenseExpirationDate = GetLicenseExpirationDate(license);
                if (licenseExpirationDate.CompareTo(DateTime.Now) > 0)
                    return false;
            }
            catch
            {
                return true;
            }

            return true;
        }

        /// <summary>
        /// Check if the current license is expired
        /// </summary>
        /// <returns></returns>
        public bool IsCurrentLicenseExpired()
        {
            return IsLicenseExpired(CurrentLicense);
        }

        /// <summary>
        /// Check if a license is for a product
        /// </summary>
        /// <param name="product"></param>
        /// <param name="license"></param>
        /// <returns></returns>
        public static bool IsLicenseProduct(string product, XMLLicense license)
        {
            return (license.Product.CompareTo(product) == 0 ? true : false);
        }

        /// <summary>
        /// Check if the current license is for a product
        /// </summary>
        /// <param name="product"></param>
        /// <returns></returns>
        public bool IsCurrentLicenseProduct(string product)
        {
            return IsLicenseProduct(product, CurrentLicense);
        }

        /// <summary>
        /// Get a license machine hash
        /// </summary>
        /// <param name="license"></param>
        /// <returns></returns>
        public static string GetLicenseMachineHash(XMLLicense license)
        {
            return license.MachineHash;
        }

        /// <summary>
        /// Get the current license machine hash
        /// </summary>
        /// <returns></returns>
        public string GetCurrentLicenseMachineHash()
        {
            return GetLicenseMachineHash(CurrentLicense);
        }
                
        /// <summary>
        /// Get a license expiration date
        /// </summary>
        /// <param name="license"></param>
        /// <returns></returns>
        public static DateTime GetLicenseExpirationDate(XMLLicense license)
        {
            return DateTime.ParseExact(license.ExpirationDate, "yyyy/MM/dd", System.Globalization.CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Get the current license expiration date
        /// </summary>
        /// <returns></returns>
        public DateTime GetCurrentLicenseExpirationDate()
        {
            return GetLicenseExpirationDate(CurrentLicense);
        }

        /// <summary>
        /// Get a license owner
        /// </summary>
        /// <param name="license"></param>
        /// <returns></returns>
        public static string GetLicenseOwner(XMLLicense license)
        {
            return license.Owner;
        }

        /// <summary>
        /// Get the current license owner
        /// </summary>
        /// <returns></returns>
        public string GetCurrentLicenseOwner()
        {
            return GetLicenseOwner(CurrentLicense);
        }

        /// <summary>
        /// Get a license meta value for a key
        /// </summary>
        /// <param name="key"></param>
        /// <param name="license"></param>
        /// <returns></returns>
        public static string GetLicenseMeta(string key, XMLLicense license)
        {
            return license.Meta.Where(r => r.Key == key).FirstOrDefault().Value;
        }

        /// <summary>
        /// Get the current license meta value for a key
        /// </summary>
        /// <param name="product"></param>
        /// <param name="key"></param>
        /// <returns></returns>
        public string GetCurrentLicenseMeta(string key)
        {
            return GetLicenseMeta(key, CurrentLicense);
        }
    }
}
