#ifndef COLINprintASN2
#define COLINprintASN2



#define dumphex {printf("Line %d\n",__LINE__); printHex(stdout,pData,32);}

// void  get_signer_identifier(char * pData, int length);

#include <lookupOID.h>
#include <gskcms.h>
#include <utilities.h>
#include <read_signed.h>
#include <read_encrypted.h>
#include <utilities.h>
/*get_signer_identifier

SignedData ::= SEQUENCE {
     version Version,
     digestAlgorithms DigestAlgorithmIdentifiers,
     contentInfo ContentInfo,
     certificates
        [0] IMPLICIT ExtendedCertificatesAndCertificates
          OPTIONAL,
     crls
       [1] IMPLICIT CertificateRevocationLists OPTIONAL,
     signerInfos SignerInfos }
     
*/


/*
SignerIdentifier ::= CHOICE {
        issuerAndSerialNumber IssuerAndSerialNumber,
        subjectKeyIdentifier [0] SubjectKeyIdentifier }

        IssuerAndSerialNumber ::= SEQUENCE {
        issuer Name,
        serialNumber CertificateSerialNumber }        
*/

#ifdef delete
// pass the signer id data.  Convert to issuer + serial number string
void  get_signer_identifier(char * pData, int length)
{
   gsk_status rc;
   gsk_buffer stream;
   stream.data = pData;
   stream.length = length; 
   pkcs_signer_id sid;
   
   rc =  gsk_decode_signer_identifier(1, & stream,&sid ); 
   if ( rc != 0    ) 
   {   
     printf("File %s line %d gsk_decode_signer_identifier %d %8.8x %s\n",
      __FILE__,__LINE__,   rc,rc,gsk_strerror(rc)); 
      printf("Data length %d\n",length);
      printHex(stdout,pData, length );
      return;  
   } 
   char * pIssuer;
   printf("   Signer Identifier:\n");
   rc = gsk_name_to_dn( &sid.u.issuerAndSerialNumber.issuer,
                         &pIssuer); 
   if (rc == 0)
   {
      // int ll = sid.u.issuerAndSerialNumber.serialNumber.length;
      printf("   Issuer %s Serial:",pIssuer);
      printHexLine(sid.u.issuerAndSerialNumber.serialNumber.data,
                   sid.u.issuerAndSerialNumber.serialNumber.length);
   } 
   else
   {   
     printf("File %s line %d gsk_name_to_dn %d %8.8x %s\n",
      __FILE__,__LINE__, rc,rc,gsk_strerror(rc)); 
      return;  
   }       
}

#endif

char * messageDigest(char  * pIn)
{
  char * pData ;
  char * pNext;
  int l1;
  pData = pIn;
  //  message digest
  checkAndGetNext(SEQUENCE,pData,&l1); 
  pNext = pData + l1;
  checkAndGetNext(OID,pData,&l1); 
  pData = printOID(pData,&l1); // returns the char after the data
  if (pNext == pData) printf("Messagedigest match \n");
  pData = pNext;
  return pData;
}

char * getUCTIME(char * pInData)
{
    char * pChar  = pInData;
    int l;
    pChar  = getLength(pInData,&l); // get the length and set pChar to the field
    char * b;
    b = pChar;
    // the string is in ASCII so need to convert to EBCDIC by setting high bit
    for (int j = 0;j<12;j++)
      *(b+j) =  *(b+j) |0xf0 ;  // turn on high order bits ASCII -> EBCDIC
    printf("    %2.2s/%2.2s/%2.2s %2.2s:%2.2s:%2.2s\n",
                        b,   b+2,  b+4,   b+6,  b+8,  b+10);

    return pChar +l; // the next byte after this 
}


//////
//
//  printASN 
//
//////
#include <isDataType.h>


char *  printASN(char *  inData, int lData, int inIndent)
{
  char * pNext;
  int indent = inIndent + 1;
  int l1;
  char * pData = inData;
  // char * pStart = inData - 104;// start of the MQ data
  char * pEnd;
  // gsk_status rc;
  gsk_buffer inputData;
  int iValue;
  if (indent > 20) 
  {
    printf("Too many levels of nesting\n");
    return (char * ) 0;
  }
  // 
  // check it is signed data and display CMS level
  //
  inputData.data = inData;
  inputData.length = lData; 
  int content_type;
  int cms_version;
  content_type = isDataType(&inputData,&cms_version);
  printf("%s %d return from isDataType %d\n",__FILE__,__LINE__,content_type);

  if (content_type == pkcs_content_signedData) 
      printf("...Data is SignedData\n");
    
  printf("... CMS version %d\n",cms_version);

  if (content_type == pkcs_content_signedData)
  {
     read_signed(inputData);
     printf("\n\nAfter read signed \n\n");
     // and continue below
  }
  else if (content_type == pkcs_content_envelopedData    )
  {   
    read_Encrypted(inputData); // ;  , &oid);   
    return (char * ) 0;
  }
  checkAndGetNext(SEQUENCE,pData,&l1); 
//checkType(SEQUENCE) 
// 
// the header section
//
  //pData = getLength(pData,&l1);
  checkAndGetNext(OID,pData,&l1); 
  pData = printOID(pData,&l1); // returns the char after the data

  checkAndGetNext(CONTEXT,pData,&l1); 
  checkAndGetNext(SEQUENCE,pData,&l1); 
  pData = getInteger(pData,&iValue); 
  //  printf(">>> CMS version %u\n",iValue);

//  
// end of header 
//
////////////////////
//  The digest algorithm
checkAndGetNext(SET,pData,&l1); 

char * pSeq2 = pData + l1; // past this section
{ // this is SHA256 or similar  SEQ,OID,NULL
    checkAndGetNext(SEQUENCE,pData,&l1);
    checkAndGetNext(OID,pData,&l1); 
    pData = printOID(pData,&l1); // returns the char after the data
} 
 
/////////////////////////
// skip to the end of the previous set - the digest algorithm
pData = pSeq2;
//  Now do the contentinfo
  //
  // we now have pkcs7-data followed by the context and data
  checkAndGetNext(SEQUENCE,pData,&l1); 
  checkAndGetNext(OID,pData,&l1); 
  pData = printOID(pData,&l1); // returns the char after the data :pkcs7-data 
  
  checkAndGetNext(CONTEXT,pData,&l1); 
  // now the user data section
  checkType(OCTET)
  ///////////////user/////////////
  pData = getUserData(pData);
  ////////////////////////////////

  checkAndGetNext(CONTEXT,pData,&l1); 
  // process the certificates
  //  decode it from stream to x509 format and print it
  getcert(pData,l1,"OK ");
  pData += l1;    // skip over the cert

  //////////////////////////////////////////////////
  ////  signerinfos 
  checkAndGetNext(SET,pData,&l1);
    char  * pSet;
    checkAndGetNext(SEQUENCE,pData,&l1); 
    pData = getInteger(pData,&iValue);  
    
    pSet = pData; // save so we can get to the next section
    pEnd = pData + l1; 
    // dumphex
 #ifdef del
        checkAndGetNext(SEQUENCE,pData,&l1); 
        // we need the start of the sequence ... for its length
        int tempLength = pData +l1 - pSet;
        pEnd = pData + l1; 

            checkAndGetNext(SEQUENCE,pData,&l1); 
            get_signer_identifier(pSet,tempLength);
#endif 
      try{
        gsi gsi2(pData);
        // printf("   Issuer %s Serial:",pIssuer);
        std::cout << "Issuer:Serial:"; 
        std::cout<< gsi2.getIssuer() ; // << gsi.getSerial();
        std::cout<< ":"  << gsi2.getSerial() << "\n" ;             
           //pData +=l1 -2; // dont know -2 
      }
      catch (colinException e ){
        std::cerr << "exception thrown" << e.what();  
      }
       
       pData = pEnd;  

  checkAndGetNext(SEQUENCE,pData,&l1); // sha256 

      checkAndGetNext(OID,pData,&l1); 
      pData = printOID(pData,&l1); // returns the char after the data sha 256
      checkAndGetNext(FILLER,pData,&l1); 

  checkAndGetNext(CONTEXT,pData,&l1);

    checkAndGetNext(SEQUENCE,pData,&l1); // contenttype
      checkAndGetNext(OID,pData,&l1); 
      pData = printOID(pData,&l1); // object = content type
      checkAndGetNext(SET,pData,&l1); 
      checkAndGetNext(OID,pData,&l1); 
      pData = printOID(pData,&l1); // pkcs7-data 
  // signing time
  checkAndGetNext(SEQUENCE,pData,&l1); 
      checkAndGetNext(OID,pData,&l1); 
      pData = printOID(pData,&l1); // signing time
      // checkType(OID);  // signing time
      // pData = getOID(pData); // pkcs7-data
      checkAndGetNext(SET,pData,&l1);   
      pData = getUCTIME(pData);

  pData = messageDigest(pData);
  
  if (pData <= 0) return (char * ) 0;
       //  encryption type
  
  checkAndGetNext(SEQUENCE,pData,&l1);      
      pNext = pData + l1;
      
      checkAndGetNext(OID,pData,&l1); //  rsaEncryption 
      pData = printOID(pData,&l1); // returns the char after the data pkcs-7
      // the next data is the encryped data  
      // which we will skip
      // ...
       
      pData = pNext + l1;

 return 0;
}

#endif