#ifndef COLINgetSignerInfo
#define COLINgetSignerInfo
#include <string>
#include <iostream>
#include <exception>  
/*
get_signer_identifier 
*/
class gsi{

  public:
    gsi(char * );
    char * after() {return pEnd;}
    std::string getIssuer() {return issuer;} 
    std::string getSerial() {return serial;}   
  private:
  char * pEnd;
  std::string issuer; 
  std::string serial;

};


gsi::gsi(char * pIn)
{
  char * pData = pIn;
  int l1;
  issuer = "";  // preset this
  serial = ""; 
  gsk_status rc;
  pData = pIn;
  pkcs_signer_id sid;
  checkAndGetNextThrow(SEQUENCE,pData,&l1);
  pEnd = pData + l1;
  l1 = pEnd - pIn;
  gsk_buffer stream;
  stream.data = pIn;
  stream.length = l1 ; 

  rc =  gsk_decode_signer_identifier(1, & stream,&sid ); 
  if ( rc != 0    ) 
  {   
     printf("File %s line %d gsk_decode_signer_identifier %d %8.8x %s\n",
      __FILE__,__LINE__,   rc,rc,gsk_strerror(rc)); 
      printf("Data length %d\n",l1);
      printHex(stdout,pData, l1 );
      return;  
  } 

  char * pIssuer;
  rc = gsk_name_to_dn( &sid.u.issuerAndSerialNumber.issuer,
                         &pIssuer); 
  if (rc == 0)
  {
      issuer = std::string(pIssuer);
      serial = std::string(bufferHexLine(sid.u.issuerAndSerialNumber.serialNumber.data,
                                         sid.u.issuerAndSerialNumber.serialNumber.length));

      rc = gsk_free(pIssuer); 
      if (rc != 0)
      {
        printf(".. %s %d return code from gsk_free %8.8x\n",__FILE__,__LINE__,rc);
      }                             
                   
  } 
  else
  {   
     printf("File %s line %d gsk_name_to_dn %d %8.8x %s\n",
      __FILE__,__LINE__, rc,rc,gsk_strerror(rc)); 
      return;  
  }  
};


class KeyEncryptionAlgorithmIdentifier{

  public:
    gsi(char * );
    char * after() {return pEnd;}
    KeyEncryptionAlgorithmIdentifier(char * pIn);
    std::string value() {return id;} 
  private:
  std::string id; 
  char * pEnd;
};
KeyEncryptionAlgorithmIdentifier::KeyEncryptionAlgorithmIdentifier(char * pIn)
{
  int l1;
  char * pData = pIn;
 
  pData = checkAndGetNextThrow(SEQUENCE,pData,&l1); // was pData
  pEnd = pData + l1;
  // data like rsaEncryption 
  checkAndGetNextThrow(OID,pData,&l1); 
  id = std::string(getOID2(pData,&l1));
  // pData = printOID(pData,&l1); // returns the char after the data
}
#endif