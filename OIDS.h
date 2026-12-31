#ifndef COLINOIDS
#define COLINOIDS
typedef struct tagOIDs {
      char * value;
      char * name;
   } myOIDS;
   // typedef struct tagOIDs OIDS;  
   myOIDS OIDS[] = {{"1.2.840.113549.1.7.2","Signed data"},
                  {"1.2.840.113549.1.7.1","pkcs_content_data"}, 
                  {"1.2.840.113549.1.7.2","pkcs_content_signedData"}, 
                  {"1.2.840.113549.1.7.3","pkcs_content_envelopedData"}, 
                  {"1.2.840.113549.1.7.4","pkcs_content_signedAndEnvelopedData"}, 
                  {"1.2.840.113549.1.7.5","pkcs_content_digestedData"}, 
                  {"1.2.840.113549.1.7.6","pkcs_content_encryptedData"}, 
                  {"1.2.840.113549.1.9.4","Message Digest"},
                  {"1.2.840.113549.1.1.1","RSAES-PKCS1-v1_5 encryption"},
                  {"2.16.840.1.101.3.4.2.1","SHA256"},
                  {"1.2.840.113549.1.7.1","id-data pkcs7-data"},
                  {"1.2.840.113549.1.1.11","SHA256 and RSA"},
                  {"2.5.4.10","organizationName"},
                  {"2.5.4.11","organizationalUnitName"},
                  {"2.5.4.3","cn"},
                  {"2.5.4.6","country"},
                  {"2.5.4.10","organizationName"},
                  {"2.16.840.1.101.3.4.1.42","aes256-CBC-PAD"},
                  {"2.16.840.1.101.3.4.1.2","aesCbc128 "},
                  {"2.16.840.1.101.3.4.1.42","x509_alg_aesCbc256"}, 
                  {"1.2.840.113549.1.1.1","RSAES-PKCS1-v1_5 encryption"},
                  {"1.2.840.113549.1.9.3","contentType"}, 
                  {"1.2.840.113549.1.9.5","signingTime"},
                  //  x509_purpose_serverAuth 
                  {"1.3.6.1.5.5.7.3.1",      "serverAuth"},             
                  {"1.3.6.1.5.5.7.3.2",      "clientAuth"},             
                  {"1.3.6.1.5.5.7.3.3",      "codeSigning"},            
                  {"1.3.6.1.5.5.7.3.4",      "emailProtection"},        
                  {"1.3.6.1.5.5.7.3.8",      "timeStamping"},           
                  {"1.3.6.1.5.5.7.3.9",      "ocspSigning"},            
                  {"2.5.29.37.0",            "anyExtKeyUsage"},         
                  {"1.3.6.1.5.2.3.4",        "kpClientAuth"},           
                  {"1.3.6.1.4.1.311.20.2.2", "msSmartCardLogon"},       
                  {"1.3.6.1.5.2.3.5",         "kdcAuth"},               
                  {"9999","End marker"} 
                  };
                  
                 
#endif                  