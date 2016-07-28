#region License
// Copyright (c) 2014 AvioBrain
//                    Davide Gironi
//
// Please refer to LICENSE file for licensing information.
#endregion

using System;
using System.Xml.Serialization;

namespace AB.License.Objects
{
    [Serializable()]
    [XmlRoot("license")]
    public class XMLLicense
    {
        [XmlElement("product")]
        public string Product { get; set; }
        [XmlElement("expirationDate")]
        public string ExpirationDate { get; set; }
        [XmlElement("owner")]
        public string Owner { get; set; }
        [XmlElement("machineHash")]
        public string MachineHash { get; set; }
        [XmlArray("meta")]
        [XmlArrayItem("add", typeof(XMLLicenseMeta))]
        public XMLLicenseMeta[] Meta { get; set; }
    }
}
