#region License
// Copyright (c) 2014 AvioBrain
//                    Davide Gironi
//
// Please refer to LICENSE file for licensing information.
#endregion

using System;
using System.Security.Cryptography;
using System.Text;

namespace AB.License.Helpers
{
    public static class ABMachineId
    {
        /// <summary>
        /// Get machine identifier
        /// </summary>
        /// <returns></returns>
        public static string GetIdentifierHash()
        {
            string ret = "";

            string mobo_id = GetPeripIdentifier("Win32_BaseBoard", "SerialNumber")
                + GetPeripIdentifier("Win32_BaseBoard", "Model")
                + GetPeripIdentifier("Win32_BaseBoard", "Manufacturer")
                + GetPeripIdentifier("Win32_BaseBoard", "Name")
                + GetPeripIdentifier("Win32_BaseBoard", "SerialNumber");

            string disc_Id = GetPeripIdentifier("Win32_DiskDrive", "Model")
                + GetPeripIdentifier("Win32_DiskDrive", "Manufacturer")
                + GetPeripIdentifier("Win32_DiskDrive", "Signature")
                + GetPeripIdentifier("Win32_DiskDrive", "TotalHeads");

            ret = mobo_id + disc_Id;

            using (MD5 md5 = MD5.Create())
            {
                byte[] serialb = md5.ComputeHash(Encoding.ASCII.GetBytes(ret));
                ret = Convert.ToBase64String(serialb);
            }

            return ret;
        }

        /// <summary>
        /// get a peripheral identifier
        /// </summary>
        /// <param name="wmiClass"></param>
        /// <param name="wmiProperty"></param>
        /// <returns></returns>
        private static string GetPeripIdentifier(string wmiClass, string wmiProperty)
        {
            string result = "";
#if NET5_0_OR_GREATER
            if (!OperatingSystem.IsWindows())
                return result;
#endif
            System.Management.ManagementClass mc = new System.Management.ManagementClass(wmiClass);
            System.Management.ManagementObjectCollection moc = mc.GetInstances();
            foreach (System.Management.ManagementObject mo in moc)
            {
                if (result == "")
                {
                    if (mo[wmiProperty] != null)
                    {
                        try
                        {
                            result = mo[wmiProperty].ToString();
                            break;
                        }
                        catch
                        { }
                    }
                }
            }
            return result;
        }
    }
}
