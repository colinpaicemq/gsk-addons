#ifndef COLINUTILITIES
#define COLINUTILITIES

#define ifcase(value) case value: v = #value; break;
char ccpBuffer[1024*1024]; // plenty big enough
const char * blanks = "                                             ";
//void print_cert(pkcs_certificate * pc );
char * ccpformattime(struct tm * timeval, char * dest) ;
void print_x509_algorithm_type( x509_algorithm_type ai,int indent);

void print_certs(pkcs_certificates * pcs);

void print_gsk_attributes_signers(gsk_attributes_signers  * ass);
void print_gsk_attributes_signer(gsk_attributes_signer  * as);
char * getAlgorithmType (x509_algorithm_type ai);
void * printHexLine(char * p, int lData);

char * hexof(char * in, int length, char * out);

char *  print_extensions( x509_extensions * pXE);
char * printOID(char * pData,int * length);
char * getInteger(char * pInData, int * value);

#define SEQUENCE 0x30
#define INTEGER  0x02
#define OCTET    0x04
#define SET      0x31
#define OID      0x06
#define CONTEXT  0xA0  
#define FILLER   0x05
#define UNKNOWN13 0x13 
//  0x16 is an ASCII string
#define IIA5String  0x16
#define OPTIONAL 0x80
//  type 2  dNSNamefield
#define DNS 0x82
// IP address
#define IPADDRESS 0x87
#define OCTET    0x04
#define BITSTRING  0x03

#define checkType(name) \
if (*pData != name)  \
   {   \
    printf("MAC 226 File %s line %d: Expected %s\n",__FILE__,__LINE__,#name);\
    printHex(stdout,pData,16); \
    return (char * ) 0 ;\
  }
#define checkAndGetNext(type,a,b) \
 a = getLength2(type,__FILE__,__LINE__,a,b, #type);\
 if ( a == 0) return (char * ) 0;  // there was a problem

 #define checkAndGetNextRC4(type,a,b) \
 a = getLength2(type,__FILE__,__LINE__,a,b, #type);\
 if ( a == 0) return 4;  // there was a problem
 
// #define checkAndGetNextC(type,a,b) 
// a = getLength2(type,__FILE__,__LINE__,a,b, #type);\
// if ( a == 0) return (char *) 0 ;  // there was a problem
 

//#define checkTypeP(name) \
//if (*pData != name)  \
//   {   \
//      printf("MAC 242 File %s line %d: Expected %s\n",__FILE__,__LINE__,#name);\
//      printHex(stdout,pData,16); \
//      return (char *) 0 ;\
//  }  

#include <OIDS.h>




char * bufferHexLine(char * p, int lData) ///,char * buffer,int lBuffer)
{
    char * pBuffer = &ccpBuffer[0];
    int i;
    char * pp;
    int printOffset = 0;
    pp = p;

    for (i = 0;i<lData;i++)
    {
       if(i % 4 == 0 && i > 0 ) 
           printOffset += sprintf(pBuffer+printOffset," %2.2X",*pp);
       else
         printOffset += sprintf(pBuffer+printOffset,"%2.2X",*pp);
        pp ++; 
    }
    * (pBuffer+printOffset) = 0; // make the trailing , a trailing null
    return &ccpBuffer[0];
}

void * printHexLine(char * p, int lData)
{
    // ggchar buffer[1000];
    printf("%s\n",bufferHexLine(p,lData)) ; // ,&buffer[0],sizeof(buffer));
    // printf("%s\n",buffer);


}


char * getLength(char * pInData, int * iLength)
{
  // move past the function
  char * pData = pInData;
  pData ++;
  unsigned char c;
  c = * pData;
  int length = c;

  if (length > 128  ) // then complex length field
  {
     int l1 = *pData & 0x7f ;// remove the top bit
     length = 0;
     pData ++; // move over der length

     for (int loop = 0; loop < l1;loop++)
     {
       length = length * 256 + * pData ;
       pData ++; // past this one 
    }
  }
  else 
  {
    pData ++; // point past the length field
  }
  // printf("?? %s %d  length %d\n",__FILE__,__LINE__,length);
  * iLength= length;  // return this value
  return pData; // the next valid data
 }

char * getInteger(char * pInData, int * value)
{
  char * pInteger = pInData;
  int l;
  int v = 0;
  pInteger = getLength(pInData,&l);
  
  for (int i = 0;i< l;i++)
  {
     v = v * 256 + * pInteger;
     pInteger ++;
  }
  * value = v;
  return pInteger;
}
// #define checkAndGetNext(type,a,b) \
// getLength2(type,__FILE__,__LINE__,a, #type);
// this checks the type is as expected, gets the length of the data and points to the data

char * getLength2(char type,char * fileName, int line, char * pInData, int * iLength, char * sType)
{
  
   if (*pInData != type)  
   {   
    printf(" File %s line %d: Expected %s %2.2x \n",fileName,line,sType,type);
    printHex(stdout,pInData,16); 
    return (char *)  0;
  } 
  return getLength(pInData, iLength); // the data past the length
}



char * getUserData(char * pInData )
{
  char * pChar  = pInData;
  int l;
  // int v = 0;
  pChar  = getLength(pInData,&l);
  printf("Printing user data\n");
  printHex(stdout,pChar,l);  
  return pChar +l; // the next byte after this
}

char * lookup_OIDS(char * pIn)
{
   int nOIDS;
   nOIDS = sizeof(OIDS)/sizeof(OIDS[0]);
   int iOIDS;
   for (iOIDS =0 ; iOIDS< nOIDS;iOIDS++)
   {
      if (strcmp(OIDS[iOIDS].value,pIn) == 0)
      {
         return OIDS[iOIDS].name; 
      }
   }    
   return pIn; // what we passed in
}
char * getOID2(char * pData,int * length)
{

   char myBuffer[50];
   //char * returned = & myBuffer[0];
   int printOffset = 0;
   char * pEnd;
   pEnd = pData + *length;   
   // the first 2 numbers are "compressed" into one field 
   int i1,i2;
   if  (( * pData) <= 39)
   {
      i1 = 0;i2 = *pData;
   }
   else if  (( * pData) <= 79)
   {
         i1 = 1;i2 = (*pData) - 40; 
   }
   else
   {
      i1 = 2;i2 = (*pData) - 80;        
   }
   printOffset += sprintf(myBuffer+printOffset,"%u.%u.\0",i1,i2);
   pData ++; 
   while (pData < pEnd)
   {
      int value = 0;      
      while ( *pData > 127) //top bit is on
      {
        value +=( * pData) & 0x7f; 
        value = value * 128 ; /// shift it 
        pData ++;
      } 
      value += * pData;
      printOffset += sprintf(myBuffer+printOffset,"%u.\0",value);
      pData ++; 
   }
   * (myBuffer+printOffset-1) = 0; // remove the trailing ,
   // now convert a 1.2.3.4 string to a descriptive string
   return  lookup_OIDS(myBuffer);
}

char * printOID(char * pData,int * length)
{
   printf(">>> OIDS %s\n",getOID2(pData,length));
   #ifdef delete
    prinf("In printOID %s %d\n",__FILE__,__LINE__);
   char myBuffer[50];
   //char * returned = & myBuffer[0];
   int printOffset = 0;
   char * pEnd;
   pEnd = pData + *length;   
   // the first 2 numbers are "compressed" into one field 
   int i1,i2;
   if  (( * pData) <= 39)
   {
      i1 = 0;i2 = *pData;
   }
   else if  (( * pData) <= 79)
   {
         i1 = 1;i2 = (*pData) - 40; 
   }
   else
   {
      i1 = 2;i2 = (*pData) - 80;        
   }
   printOffset += sprintf(myBuffer+printOffset,"%u.%u.\0",i1,i2);
   pData ++; 
   while (pData < pEnd)
   {
      int value = 0;      
      while ( *pData > 127) //top bit is on
      {
        value +=( * pData) & 0x7f; 
        value = value * 128 ; /// shift it 
        pData ++;
      } 
      value += * pData;
      printOffset += sprintf(myBuffer+printOffset,"%u.\0",value);
      pData ++; 
   }
   * (myBuffer+printOffset-1) = 0; // remove the trailing ,
   // now convert a 1.2.3.4 string to a descriptive string
   returned = lookup_OIDS(myBuffer);
   // strncpy(buffer,myBuffer,sizeof(myBuffer));
   printf(">>> OID %s\n",returned);  
   #endif
   return pData + *length;
}



char * getOID(char * pInData) // int * lData)
{  // char * pOID = pInData;
  int l;
  // int v = 0;
  // printHex(stdout,pInData,12);
  char * pData  = getLength(pInData,&l);
  printOID(pData,&l);
  char * pEnd = pData + l;
  //  replace with deleted
  return pEnd;
}

int getCertAlgorithm(x509_certificate *   pX509, char * pBuffer,int lBuffer)
{
   strncpy(pBuffer,getAlgorithmType(pX509-> signatureAlgorithm.type),lBuffer );
   return 0;
}    
    

char * getCertDate(gsk_timeval    *   pDate) // , char * pBuffer,int lOutput)
{
  char * a;
  char * pBuffer = &ccpBuffer[0];
  gsk_time_format time_format ; // routine sets this to type of value
  gsk_format_time (
      pDate,
      & time_format,
      &a        );

   sprintf(pBuffer, 
                     "%2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s",
                      a,   a+2,  a+4,   a+6,  a+8,  a+10);

  gsk_free_string(a);  // must free it once used
  return &ccpBuffer[0];
}

char *  getCertFromDate(x509_certificate *   pX509) // , char * pBuffer,int lBuffer)
{
      return getCertDate(& pX509 -> tbsCertificate.validity.notBefore) ; // , pBuffer,lBuffer);
}    

char * getCertToDate(x509_certificate *   pX509) // , char * pBuffer,int lBuffer)
{
     return getCertDate(& pX509 -> tbsCertificate.validity.notAfter);// , pBuffer,lBuffer);
}    



//  get cert signer or issuer
char * getCertSI(x509_name  *   pX509_name) // , char * pBuffer,int lOutput)
{
    char * pBuffer = &ccpBuffer[0];
    char buffer[1024]; // should be big enough for most things
    char * pOutput; // we are returned the string
    gsk_status rc;
    rc =  gsk_name_to_dn (
             pX509_name,
             & pOutput);
    if (rc != 0) 
    {
       sprintf(buffer,"File: %s Line: %d. Subject gsk_name_to_dn %d %8.8x %s\n",
          __FILE__, 
          __LINE__,
          rc,rc,gsk_strerror(rc)); 
          return "Error getting the dn"; 
    } 
    // int lString = strlen(pOutput);
    /// printf("====%s %d size %d\n",__FILE__, __LINE__, lString);
    strcpy(pBuffer,pOutput);
    gsk_free_string(pOutput); 
    return pBuffer;
}

char *  getCertSerial(x509_certificate *   pX509)// , char * pBuffer,int lBuffer)
{
   return bufferHexLine(pX509->tbsCertificate.serialNumber.data,
                        pX509->tbsCertificate.serialNumber.length);

                       //pBuffer,
                       //lBuffer);
   // return pBuffer;
}
char *  getCertSubject(x509_certificate *   pX509 ) //, char * pBuffer,int lOutput)
{
    return getCertSI(& pX509 ->tbsCertificate.subject); //,pBuffer,lOutput);
}
char * getCertIssuer(x509_certificate *   pX509 ) //, char * pBuffer,int lOutput)
{
    // int rc;
    return getCertSI(& pX509 ->tbsCertificate.issuer); //,pBuffer,lOutput);
    // return rc;
}


void printCertInfo( x509_certificate *   pX509)
{
      char buffer[1000];
      int rc;
      // getCertSubject(pX509, &buffer[0],sizeof(buffer))
      printf("  Subject: %s\n",getCertSubject(pX509));// , &buffer[0],sizeof(buffer)));
      printf("  Issuer:%s\n",getCertIssuer(pX509)); //, &buffer[0],sizeof(buffer)));
      printf("  Serial:%s\n",getCertSerial(pX509)); // , &buffer[0],sizeof(buffer)));
      
      //rc =  getCertFromDate(pX509, &buffer[0],sizeof(buffer));
      printf("  From data:%s\n",getCertFromDate(pX509));

      // rc =  getCertToDate(pX509, &buffer[0],sizeof(buffer));
      printf("  To data:%s\n",getCertToDate(pX509));

      rc = getCertAlgorithm(pX509, &buffer[0],sizeof(buffer));
      printf("  Cert algorithm: %s\n",buffer);
      char * label;
 
      int iExt;
      for (iExt= 0;;iExt++)
      {
         rc = getExtension(iExt,pX509, &label, &buffer[0], sizeof(buffer));
         if (rc > 0 ) break;/// no more
         printf("    %s %s\n",label,buffer);      
      }
}

//  we have been passed a certificate from a data stream
// we need to decode it back to a normal certificate to process
void  getcert(char * pData, int length, char * title)
{
   gsk_status rc;
   gsk_buffer stream;
   stream.data = pData;
   stream.length = length;
   x509_certificate  x509;
   rc =  gsk_decode_certificate(& stream,&x509 );  
   if (rc != 0)
   {
     printf("%d gsk_decode cert %d %8.8x %s %s\n",__LINE__,
        rc,rc,gsk_strerror(rc),title); 
   }
   else      
      printCertInfo(&x509);                
}



       
char * getAlgorithmType (x509_algorithm_type ai)
{
     char * v = "Unknown type";
    switch(ai)
    {
    ifcase(x509_alg_unknown            )              
                                                   
        /*  Digest algorithms  */ 
    ifcase(x509_alg_md2Digest          )              
    ifcase(x509_alg_md5Digest          )              
    ifcase(x509_alg_sha1Digest         )              
    ifcase(x509_alg_md5Sha1Digest      )              
    ifcase(x509_alg_sha256Digest       )              
    ifcase(x509_alg_sha384Digest       )              
    ifcase(x509_alg_sha512Digest       )              
    ifcase(x509_alg_sha224Digest       )              
                                                    
            /*  Asymmetric encryption algorithms  */ 
    ifcase(x509_alg_rsaEncryption      )              
    ifcase(x509_alg_idDsa              )              
    ifcase(x509_alg_dhPublicNumber     )              
    ifcase(x509_alg_ecPublicKey        )              
                                                    
            /*  Signature algorithms  */ 
    ifcase(x509_alg_md2WithRsaEncryption )            
    ifcase(x509_alg_md5WithRsaEncryption )            
    ifcase(x509_alg_sha1WithRsaEncryption )           
    ifcase(x509_alg_dsaWithSha1        )              
    ifcase(x509_alg_md5Sha1WithRsaEncryption )        
    ifcase(x509_alg_sha256WithRsaEncryption )         
    ifcase(x509_alg_sha384WithRsaEncryption )         
    ifcase(x509_alg_sha512WithRsaEncryption )         
    ifcase(x509_alg_sha224WithRsaEncryption ) 
        /* Password Based Encryption Scheme v1 (PBES1) algorithms       */ 
        ifcase(x509_alg_pbeWithMd2AndDesCbc )           
    ifcase(x509_alg_pbeWithMd5AndDesCbc )           
    ifcase(x509_alg_pbeWithSha1AndDesCbc )          
    ifcase(x509_alg_pbeWithMd2AndRc2Cbc )           
    ifcase(x509_alg_pbeWithMd5AndRc2Cbc )           
    ifcase(x509_alg_pbeWithSha1AndRc2Cbc )          
    ifcase(x509_alg_pbeWithSha1And40BitRc2Cbc )     
    ifcase(x509_alg_pbeWithSha1And128BitRc2Cbc )    
    ifcase(x509_alg_pbeWithSha1And40BitRc4 )        
    ifcase(x509_alg_pbeWithSha1And128BitRc4 )       
    ifcase(x509_alg_pbeWithSha1And3DesCbc )         
    /*  Deprecated password-based encryption algorithms  */  
    ifcase(x509_alg_pb1WithSha1And128BitRc4 )          
    ifcase(x509_alg_pb1WithSha1And40BitRc4 )           
    ifcase(x509_alg_pb1WithSha1And3DesCbc )            
    ifcase(x509_alg_pb1WithSha1And128BitRc2Cbc )       
    ifcase(x509_alg_pb1WithSha1And40BitRc2Cbc )        
                                                        
            /*  Symmetric encryption algorithms  */ 
    ifcase(x509_alg_desCbcPad          )               
    ifcase(x509_alg_desEde3CbcPad      )               
    ifcase(x509_alg_rc2CbcPad          )               
    ifcase(x509_alg_rc4                )               
    ifcase(x509_alg_aesCbcPad          )               
    ifcase(x509_alg_aesGcm             )               
    ifcase(x509_alg_aesCbc128          )               
    ifcase(x509_alg_aesCbc256          )               
    ifcase(x509_alg_chaCha20Poly1305   )               
                                                        
            /*  ECC Signature algorithms  */ 
    ifcase(x509_alg_ecdsaWithSha1      )               
    ifcase(x509_alg_ecdsaWithSha224    )               
    ifcase(x509_alg_ecdsaWithSha256    )               
    ifcase(x509_alg_ecdsaWithSha384    )               
    ifcase(x509_alg_ecdsaWithSha512    )               
                                                        
            /*  DSA Signature algorithms  */ 
    ifcase(x509_alg_dsaWithSha224      )               
    ifcase(x509_alg_dsaWithSha256      )               
                                                        
            /*  RSASSA-PSS algorithms                */ 
    ifcase(x509_alg_rsaMgf1            )               
    ifcase(x509_alg_rsaSsaPss          )               
    ifcase(x509_alg_mgf1Sha256WithRsaSsaPss )          
    ifcase(x509_alg_mgf1Sha384WithRsaSsaPss )          
    ifcase(x509_alg_mgf1Sha512WithRsaSsaPss )          
        
            /*  Encryption Scheme algorithms  */ 
    ifcase(x509_alg_pbes2              )               
    ifcase(x509_alg_pbkdf2             )               
                                                        
            /*  HMAC Digest algorithms for PBKDF2  */ 
    ifcase(x509_alg_hmacWithSha224     )               
    ifcase(x509_alg_hmacWithSha256     )               
    ifcase(x509_alg_hmacWithSha384     )               
    ifcase(x509_alg_hmacWithSha512     ) 
    
            /* Password Based Encryption Scheme v2 (PBES2) algorithms       */ 
    ifcase(x509_alg_pbes2WithSha256AndAesCbc256 )     
    ifcase(x509_alg_pbes2WithSha384AndAesCbc256 )  

    ifcase(x509_alg_maximum            ) 
    default:
        v = "Unrecognised"; 
        printf("File %s line %d unrecognised getAlgorithmType %d\n",ai); 
    }
    return v;
}
void print_x509_algorithm_type( x509_algorithm_type ai,int indent)
{

   char * v = getAlgorithmType(ai); 
   printf("%*.*sCertificate algorithm :%s\n",
        indent,indent,blanks,
        v);
}

void print_certs(pkcs_certificates * pcs)
{
  // pkcs_certificate has a count and array of certs
  // iterate over them all
  int i;
  pkcs_certificate * pc = & pcs-> certificates[0];

  for (i = 1; i <= pcs-> count;i++)
  {
    printf("Certificate %i\n",i);
    printf("==========\n");
    //print_cert(pc);
    if (pc -> type == pkcs_certtype_certificate)
        printCertInfo(& pc-> u.certificate);
    else 
    if (pc -> type == pkcs_certtype_extendedCertificate)
    {
        printf(">>>>>>>>>>>>Needs more work to print attributes etc \n\n");
        printCertInfo(&pc-> u.extendedCertificate.extendedCertificateInfo.certificate );
    }  

    pc ++;
    printf(" \n");
  }  
                  
}

void print_gsk_attributes_signers(gsk_attributes_signers  * ass)
{
  gsk_attributes_signer * as; // one instance      
  int i;
  printf("%d print_gsk_attributes_signers ci=ount %d\n",__LINE__, ass -> count );
  as = ass -> attributesSigners;
  for (i = 1;i <= ass -> count;i++)
  { 
    printf("Signer %i\n",i);  
    printf("========\n");
    print_gsk_attributes_signer(as);
    as ++;
    printf(" \n");
  }  
}

void print_gsk_attributes_signer( gsk_attributes_signer  * as)
{
   gsk_status gskrc; 
   char * pName;                               
   pName   = "Unknown";  
   // char output[60];                                                      
   gskrc =  gsk_name_to_dn (                                                   
            &as -> signer,                                   
            &pName); 
   if (gskrc != 0)                                                             
        printf("Attribute signer, signers name gsk_name_to_dn  %s\n",  gsk_strerror(gskrc));               
    printf("Attribute signers name:%s\n",pName); 
    gsk_free_string(pName); 
    // char buffer[1000];
    printf("Serial Number:%s\n",
        bufferHexLine(as -> serialNumber.data,
                      as -> serialNumber.length)) ;
                     //  &buffer[0],sizeof(buffer)));
    #ifdef delete                   
    printf("Serial number Hex     :%s\n",hexof( //delete
        as -> serialNumber.data,
        as -> serialNumber.length,
        &output[0])  );
    #endif 
    // algorithm type
    print_x509_algorithm_type(as-> digestAlgorithm,0); 
}


char * A2E(char * b,int l)
{
   char ascii_tab[256] = ASCII_STRING ; 
   char * p = (char * ) b;
   for (int i = 0; i< l; i++ )
   {
        * (p + i)   = ascii_tab[ *( p+ i)];
   }
    return b;
}

#include <printExtensions.h>
#include <printASN2.h>

#endif // stop multiple include