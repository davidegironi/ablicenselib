#region License
// Copyright (c) 2014 AvioBrain
//                    Davide Gironi
//
// Please refer to LICENSE file for licensing information.
#endregion

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace AB.License.Helpers
{
    internal static class ABXMLRSASignHelper
    {
        /// <summary>
        /// Sign an XML doc
        /// </summary>
        /// <param name="rsaKey"></param>
        /// <param name="xmlDoc"></param>
        internal static void SignXml(RSACryptoServiceProvider rsaKey, ref XmlDocument xmlDoc)
        {
            if (xmlDoc == null)
                throw new ArgumentNullException();
            if (rsaKey == null)
                throw new ArgumentNullException();

            //create a SignedXml object.
            SignedXml signedXml = new SignedXml(xmlDoc);

            //add the key to the SignedXml document.
            signedXml.SigningKey = rsaKey;

            //create a reference to be signed.
            Reference reference = new Reference();
            reference.Uri = ""; //sign all document

            //add an enveloped transformation to the reference.
            XmlDsigEnvelopedSignatureTransform env = new XmlDsigEnvelopedSignatureTransform();
            reference.AddTransform(env);

            //add the reference to the SignedXml object.
            signedXml.AddReference(reference);

            //compute the signature.
            signedXml.ComputeSignature();

            //get the XML representation of the signature and save it to an XmlElement object.
            XmlElement xmlDigitalSignature = signedXml.GetXml();

            //append the element to the XML document.
            xmlDoc.DocumentElement.AppendChild(xmlDoc.ImportNode(xmlDigitalSignature, true));
        }


        /// <summary>
        /// Verify the signature of an XML file against an asymmetric algorithm and return the result
        /// </summary>
        /// <param name="rsaKey"></param>
        /// <param name="xmlDoc"></param>
        /// <returns></returns>
        internal static bool VerifyXml(RSACryptoServiceProvider rsaKey, XmlDocument xmlDoc)
        {
            if (xmlDoc == null)
                throw new ArgumentNullException();
            if (rsaKey == null)
                throw new ArgumentNullException();

            //create a new SignedXml object and pass it  the XML document class.
            SignedXml signedXml = new SignedXml(xmlDoc);

            //find the "Signature" node and create a new  XmlNodeList object.
            XmlNodeList nodeList = xmlDoc.GetElementsByTagName("Signature");

            //throw an exception if no signature was found. 
            if (nodeList.Count <= 0)
            {
                throw new CryptographicException("Verification failed: No Signature was found in the document.");
            }

            //throw an exception if more than one signature was found. 
            if (nodeList.Count >= 2)
            {
                throw new CryptographicException("Verification failed: More that one signature was found for the document.");
            }

            //load the first <signature> node.  
            signedXml.LoadXml((XmlElement)nodeList[0]);

            //check the signature and return the result. 
            return signedXml.CheckSignature(rsaKey);
        }

        /// <summary>
        /// Check is the XML file has signature
        /// </summary>
        /// <param name="xmlDoc"></param>
        /// <returns></returns>
        internal static bool HasSignature(XmlDocument xmlDoc)
        {
            if (xmlDoc == null)
                throw new ArgumentNullException();

            //create a new SignedXml object and pass it  the XML document class.
            SignedXml signedXml = new SignedXml(xmlDoc);

            //find the "Signature" node and create a new  XmlNodeList object.
            XmlNodeList nodeList = xmlDoc.GetElementsByTagName("Signature");

            //check for signature
            if (nodeList.Count <= 0 || nodeList.Count >= 2)
            {
                return false;
            }

            return true;
        }
    }
}
