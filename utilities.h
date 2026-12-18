#ifndef COLINUTILITIES
#define COLINUTILITIES

#define ifcase(value) case value: v = #value; break;

const char * blanks = "                                             ";
void print_cert(pkcs_certificate * pc );
char * ccpformattime(struct tm * timeval, char * dest) ;
void print_x509_algorithm_type( x509_algorithm_type ai,int indent);

void print_certs(pkcs_certificates * pcs);

void print_gsk_attributes_signers(gsk_attributes_signers  * ass);
void print_gsk_attributes_signer(gsk_attributes_signer  * as);
char * getAlgorithmType (x509_algorithm_type ai);
void * printHexLine(char * p, int lData);

char * hexof(char * in, int length, char * out);

char *  print_extensions( x509_extensions * pXE);

#include <printASN2.h>


#include <OIDS.h>

char * printOID(char * pData,int * length);
char * getInteger(char * pInData, int * value);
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

void * printHexLine(char * p, int lData)
{
    int i;
    char * pp;
    pp = p;

    for (i = 0;i<lData;i++)
    {
      if (i %64 ==  0 && i > 0 ) 
           printf("\n%2.2X",*pp);
      else 
      if(i % 4 == 0 && i > 0 ) 
          printf(" %2.2X",*pp);
      else printf("%2.2X",*pp);
      pp ++; 
    }  
    printf("\n");
}

int bufferHexLine(char * p, int lData,char * buffer,int lBuffer)
{
    int i;
    char * pp;
    int printOffset = 0;
    pp = p;

    for (i = 0;i<lData;i++)
    {
      if(i % 4 == 0 && i > 0 ) 
         printOffset += sprintf(buffer+printOffset," %2.2X",*pp);
      else
       printOffset += sprintf(buffer+printOffset,"%2.2X",*pp);
      pp ++; 
    }
    * (buffer+printOffset) = 0; // make the trailing , a trailing null
    return 0;
}



static void print_octet_string (
    int                 indent,
    gsk_size            length,
    void *              data)
{
    int                 i, j;
    gsk_octet           *src = (gsk_octet *)data;

    for (i=0; i<length; i+=16) {

        printf("%s", "Octet");

        for (j=0; j<indent; j++)
            printf(" ");

        for (j=0; j<16; j++, src++) {
            if (i+j >= length)
                break;

            printf(" %2.2X", *src);
        }

        printf("\n");
    }
}

#ifdef delete
static void old_print_oid ( gsk_oid * oid)
{
    int n = oid -> count;
    int i;
    gsk_uint32 * start = oid -> elements;
//  printf("print_oid %u\n",n);
//  printHex(stdout,start,n*4);
    printf("%s", "OID     ");
    for (i=0; i<n     ;i++  ) {

        printf("%u ",* start);
        start ++;
    }
        printf("\n");
}

#endif

void gsk_oid_to_string(gsk_oid * oid,char * buffer)
{
   int n = oid -> count;
   int i;
   int printOffset = 0;
   gsk_uint32 * start = oid -> elements;
   // printf(">>>>gsk_oid_to_string count  %d first %d\n",n,*start);
  // printf("%s", "OID     ");
   for (i=0; i<n ;i++  ) {
        printOffset += sprintf(buffer+printOffset,"%u.\0",*start);
        start++; // the next in the array
   }
   * (buffer+printOffset-1) = 0; // make the trailing , a trailing null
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

char * printOID(char * pData,int * length)
{

   char myBuffer[50];
   char * returned = & myBuffer[0];
   int printOffset = 0;
   char * pEnd;
   pEnd = pData + *length;    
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
   int nOIDS;
   nOIDS = sizeof(OIDS)/sizeof(OIDS[0]);
   int iOIDS;
   for (iOIDS =0 ; iOIDS< nOIDS;iOIDS++)
   {
      if (strcmp(OIDS[iOIDS].value,myBuffer) == 0)
      {
         returned = OIDS[iOIDS].name;
         break;
      }
   } 
   // strncpy(buffer,myBuffer,sizeof(myBuffer));
   printf(">>> OID %s\n",returned);  
   return pData;
}

char * getOID(char * pInData) // int * lData)
{  // char * pOID = pInData;
  int l;
  // int v = 0;
  printHex(stdout,pInData,12);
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
    

int getCertDate(gsk_timeval    *   pDate, char * pBuffer,int lOutput)
{
  char * a;
  gsk_time_format time_format ; // routine sets this to type of value
  gsk_format_time (
      pDate,
      & time_format,
      &a        );

   sprintf(pBuffer, 
                     "%2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s",
                      a,   a+2,  a+4,   a+6,  a+8,  a+10);

  gsk_free_string(a);  // must free it once used
  return 0;
}

int getCertFromDate(x509_certificate *   pX509, char * pBuffer,int lBuffer)
{
    // if (pX509 -> tbsCertificate.validity.notBefore_present)
       getCertDate(& pX509 -> tbsCertificate.validity.notBefore, pBuffer,lBuffer);
    // /else strcpy(pBuffer,"**/**/** **:**:**");
}    

int getCertToDate(x509_certificate *   pX509, char * pBuffer,int lBuffer)
{
    //if (pX509 -> tbsCertificate.validity.notAfter_present)
       getCertDate(& pX509 -> tbsCertificate.validity.notAfter, pBuffer,lBuffer);
    // else strcpy(pBuffer,"**/**/** **:**:**");
}    




int getCertSI(x509_name  *   pX509_name, char * pBuffer,int lOutput)
{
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
          return rc; 
    } 
    int lString = strlen(pOutput);
    /// printf("====%s %d size %d\n",__FILE__, __LINE__, lString);
    strncpy(pBuffer,pOutput,lOutput);
    gsk_free_string(pOutput); 
    return 0;
}

int getCertSerial(x509_certificate *   pX509, char * pBuffer,int lBuffer)
{
  //printf("Serial:");
  return bufferHexLine(pX509->tbsCertificate.serialNumber.data,
                       pX509->tbsCertificate.serialNumber.length,
                       pBuffer,
                       lBuffer);
}

int getCertSubject(x509_certificate *   pX509, char * pBuffer,int lOutput)
{
    int rc;
    rc = getCertSI(& pX509 ->tbsCertificate.subject,pBuffer,lOutput);
    return rc;
}
int getCertIssuer(x509_certificate *   pX509, char * pBuffer,int lOutput)
{
    int rc;
    rc = getCertSI(& pX509 ->tbsCertificate.issuer,pBuffer,lOutput);
    return rc;
}



void printCertInfo( x509_certificate *   pX509)
{
  gsk_status gskrc;
  // gsk_buffer cert;
  
  char * pIssuer;
  char * pName;
  printf("Serial:");
  printHexLine(pX509->tbsCertificate.serialNumber.data,pX509->tbsCertificate.serialNumber.length);
  pName   = "Unknown";
  gskrc =  gsk_name_to_dn (
             & pX509 ->tbsCertificate.subject,
             &pName);
  if (gskrc != 0)
     printf("Subject gsk_name_to_dn  %s",  gsk_strerror(gskrc));

  printf("    Subject %s\n",pName);

  pIssuer   = "Unknown";
  gskrc =  gsk_name_to_dn (
         & pX509 -> tbsCertificate.issuer,
         &pIssuer);
  if (gskrc != 0)
     printf("Issuer gsk_name_to_dn  %s",  gsk_strerror(gskrc));

  printf("    Issuer  %s\n",pIssuer);
 
  // check to see if it is self signed
  if (strcmp(pIssuer,pName) == 0)
    printf("    Self signed\n");
  gsk_free_string(pIssuer);
  gsk_free_string(pName);

  // extract the not-before, and not-after dates
  char * b;
  char * a;

  gsk_time_format time_format ; // routine sets this to type of value
  gsk_format_time (
      & pX509 -> tbsCertificate.validity.notBefore,
      & time_format,
      &b        );
   gsk_format_time (
      & pX509 ->  tbsCertificate.validity.notAfter,
      & time_format,
      &a           );

   printf("    Valid date range"
                     " %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s "
                     "to %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s\n",
                      b,   b+2,  b+4,   b+6,  b+8,  b+10,
                      a,   a+2,  a+4,   a+6,  a+8,  a+10);

   gsk_free_string(b);  // must free it once used

   gsk_free_string(a);  // must free it once used
   print_x509_algorithm_type(  pX509-> signatureAlgorithm.type, 1);// , indent 1
   //printf("    signatureAlgorithm: %d\n",
   //   pX509-> signatureAlgorithm.type);

   // gsk_free_certificate(&x509);
   // tbsCertificate
   print_extensions(&pX509 -> tbsCertificate.extensions);
return;
}  

void  getcert(char * pData, int length, char * title)
{
   gsk_status rc;
   gsk_buffer stream;
   stream.data = pData;
   stream.length = length;
   x509_certificate  x;
 
   rc =  gsk_decode_certificate(& stream,&x );  
   
   if (rc != 0)
   {
     printf("%d gsk_decode cert %d %8.8x %s %s\n",__LINE__,
        rc,rc,gsk_strerror(rc),title); 
   }
   
   else      
      printCertInfo(&x);                
}

char * get_type_version(char * pInData,int * version)
{
    int l1; 
    int iValue; 
    char * pData = pInData;

    checkAndGetNext(SEQUENCE,pData,&l1); 
    checkAndGetNext(OID,pData,&l1); 
    pData = printOID(pData,&l1); // returns the char after the data

    checkAndGetNext(CONTEXT,pData,&l1);  
    checkAndGetNext(SEQUENCE,pData,&l1); 

    pData = getInteger(pData,&iValue); 
    printf(">>> CMS version %u\n",iValue);
    * version = iValue;
    return pData;
}




 #ifdef delete
      // char * pData = pInData;
      char myBuffer[50];
      // char c;
      char * returned = & myBuffer[0];
      int printOffset = 0;
      // char * pNext;
      // pNext = pData;
      // int length;
      // c = * pData;
      char * pEnd;
      //  length = lData;
         //printf("Length %u\n",length);
         pEnd = pData + l;    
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
            // printf("Value is %u\n",value);
            printOffset += sprintf(myBuffer+printOffset,"%u.\0",value);
            pData ++; 
            // printHex(stdout,buffer,printOffset);
         }
         * (myBuffer+printOffset-1) = 0; // remove the trailing ,

         int nOIDS;
         nOIDS = sizeof(OIDS)/sizeof(OIDS[0]);
         int iOIDS;
         for (iOIDS =0 ; iOIDS< nOIDS;iOIDS++)
         {
            if (strcmp(OIDS[iOIDS].value,myBuffer) == 0)
            {
               returned = OIDS[iOIDS].name;
               break;
            }
         } 
         // strncpy(buffer,myBuffer,sizeof(myBuffer));
         printf(">>> OID %s\n",returned);
   #endif

void print_cert(pkcs_certificate * pc )
{
    print_x509_algorithm_type(pc ->u.certificate. signatureAlgorithm.type,1);
    
    char longChar[8];
    int lData = pc ->u.certificate.tbsCertificate.serialNumber.length  ;
    memset(&longChar[0],0,8); // clear it
    memcpy(&longChar[8-lData],
            pc ->u.certificate.tbsCertificate.serialNumber.data, 
            lData
            ); 
    long long ll;        
    memcpy(&ll,&longChar,8);   
    printHex(stdout,&longChar,8);        
    printHex(stdout,&ll,8);         
    //printf("Serial number Hex %16.llx\n",ll);
    //long long ll = 104
    ll = 104;
    printf("16.llx  .%16.llx.\n",ll);
    printf("16.16llx  .%16.16llx.\n",ll);
    printf(".llx  .%.llx.\n",ll);
    printf("llx  .%llx.\n",ll);
    printf("Serial number Hex %llx\n",ll);
    printHex(stdout,pc ->u.certificate.tbsCertificate.serialNumber.data,
                    pc ->u.certificate.tbsCertificate.serialNumber.length );
    // print_ascii(pc ->u.certificate.tbsCertificate.serialNumber,1 );

    
    gsk_status gskrc; 
    char  subject[130];   
    char  issuer[130];     
    char * pName;   
                                                        
    pName   = "Unknown";                                                        
    gskrc =  gsk_name_to_dn (                                                   
            & pc ->u.certificate.tbsCertificate.subject,                                   
            &pName); 
    //if (rskrc != 0)
    //    printf("===333 %s\n",gsk_strerror(gskrc));                                                        
    if (gskrc != 0)                                                             
        printf("Subject gsk_name_to_dn  %s",  gsk_strerror(gskrc));              
    
    printf("Subject name:%s\n",pName);
    gsk_free_string(pName);                                                     
                                                                                
    // extract the issuer,       
    pName   = "Unknown";                                                        
    gskrc =  gsk_name_to_dn (                                                   
        & pc ->u.certificate.tbsCertificate.issuer,                                        
        &pName);                                                             
    if (gskrc != 0)                                                             
        printf("Issuer gsk_name_to_dn  %s",  gsk_strerror(gskrc));               
    printf("Issuers name:%s\n",pName); 
    gsk_free_string(pName); 
    
    // extract the valid times.
    char   b[18]; 
    char   a[18]; 
    ccpformattime ( 
        & pc ->u.certificate.tbsCertificate.validity.notBefore, 
        &b[0]     ); 
    printf("Not Before :%s\n",b);

    ccpformattime ( 
        & pc ->u.certificate.tbsCertificate.validity.notAfter, 
        &a[0]        );  
     printf("Not After : %s\n",a);  
     //printf("Signature value:\n");
     //printHex(stdout,pc ->u.certificate.signatureValue.data,
     //                pc ->u.certificate.signatureValue.length);

}

char * ccpformattime(struct tm * timeval, 
                         char * dest) 
{ 
// strftime(dest,18,"%y%m%d%H%M%SZ\n",timeval); 
 strftime(dest,18,"%y/%m/%d %H:%M:%SZ\0n",timeval); 
 return dest;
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
    print_cert(pc);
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
   char output[60];                                                      
   gskrc =  gsk_name_to_dn (                                                   
            &as -> signer,                                   
            &pName); 
   if (gskrc != 0)                                                             
        printf("Attribute signer, signers name gsk_name_to_dn  %s\n",  gsk_strerror(gskrc));               
    printf("Attribute signers name:%s\n",pName); 
    gsk_free_string(pName); 

    printf("Serial number Hex     :%s\n",hexof(
        as -> serialNumber.data,
        as -> serialNumber.length,
        &output[0])  );

    // algorithm type
    print_x509_algorithm_type(as-> digestAlgorithm,0); 
}

char * hexof(char * in, int length, char * out)
{
        int i; // input iterator
        int o; // where in the output buffer
        char chigh;
        char clow;
        char hex[16] = "0123456789ABCDEF";
        int mylength = length;
        if (length > 32)
           mylength = 32; 
        
        o = 0; // the start   
            
        for (i = 0;i < mylength;i++)
        {
            chigh = in[i]>>4; // get the top nibble
            out[o] = hex[chigh];
            o += 1;
            clow =  in[i]& 0x0f; // get the bottom nibble
            //clow =  in[i]& 0x0f; // get the bottom nibble
            out[o] = hex[clow];
            o += 1;
            if (i % 4 == 3) 
                {
                  out[o] = ' ';       
                    o += 1;
                }
        }
        out[o] = 0; // end the string
        if (i >= 32)
           memcpy(&out[o],"...",4);

        return out;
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


#ifdef delete 
void print_cert(pkcs_certificate * pc )
{
    print_x509_algorithm_type(pc ->u.certificate. signatureAlgorithm
            .type,0);
    
    // Serial number
    char output[60];
     
 
    //printf("Serial number Hex     :%llx\n",ll);
    printf("Serial number Hex     :%s\n",hexof(
        pc ->u.certificate.tbsCertificate.serialNumber.data,
        pc ->u.certificate.tbsCertificate.serialNumber.length,
        &output[0])    );
    
    // get the subject and issuer names
    gsk_status gskrc; 
    //char  subject[130];   
    //char  issuer[130];     
    char * pName;   
                                                        
    pName   = "Unknown";                                                        
    gskrc =  gsk_name_to_dn (                                                   
            & pc ->u.certificate.tbsCertificate.subject,                                   
            &pName); 
                                                      
    if (gskrc != 0)                                                             
        printf("Subject gsk_name_to_dn  %s\n",  gsk_strerror(gskrc));              
    
    printf("Subject name          :%s\n",pName);
    gsk_free_string(pName);                                                     
                                                                                
    // extract the issuer,       
    pName   = "Unknown";                                                        
    gskrc =  gsk_name_to_dn (                                                   
        & pc ->u.certificate.tbsCertificate.issuer,                                        
        &pName);                                                             
    if (gskrc != 0)                                                             
        printf("Issuer gsk_name_to_dn  %s\n",  gsk_strerror(gskrc));               
    printf("Issuers name          :%s\n",pName); 
    gsk_free_string(pName); 
    
    // extract the valid times.
    char   buffer[18]; 
  
    printf("Not Before            :%s\n",
        ccpformattime ( 
            & pc ->u.certificate.tbsCertificate.validity.notBefore, 
            &buffer[0]     ) );

    printf("Not After             :%s\n",
        ccpformattime ( 
            & pc ->u.certificate.tbsCertificate.validity.notAfter, 
            &buffer[0] ));    

    print_x509_extensions(&pc ->u.certificate.tbsCertificate.extensions);

}

#endif


#endif // stop multiple include