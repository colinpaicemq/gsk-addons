   #define printType(field) printf("ContentType %hi\n",field);
   // #define printContentType(field) print_oid(field);

#include <printASN2.h>   
void signit()
 {

  printf("\n\n Into signit2 \n");
   gsk_status rc ; 
  
   if (AMS2 == 0 ) 
   {
      printf("No record found for AMS2");
      return;
   }


   gsk_process_option po = {0,0,0,0}; // enforce key has ensigning attributes
   char * pStorage ;
   #define size 16
   pStorage = malloc(size);
   memset(pStorage,0x11,size);
   gsk_buffer buffer;
   // buffer.length = 30;
   buffer.data = "ABCDEFGF GSZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
   // buffer.length = strlen(buffer.data);
   buffer.length=size;
   buffer.data = pStorage;
   // printHex(stdout,pStorage,32);
  


   gsk_oid myoid;
   myoid.count = 3;
   unsigned int myElements[] = {1,2,3};
   myoid.elements = &myElements[0] ;

   pkcs_content_info pci;
   pci.type =  pkcs_content_data   ;
   pci.contentType = myoid;
   pci.content = buffer;

   //rc = gsk_read_content_msg ( &buffer, &pci); // convert to pci
   //printf("gsk_read_content_msg : %8.8x %s\n", rc, gsk_strerror(rc)); 
   
   pkcs_content_info output;

   pkcs_certificate pcX;
   pcX.type  =pkcs_certtype_certificate    ;
   pcX.u.certificate = AMSX -> u.certificate; 

   pkcs_certificate pc;
   pc.type  =pkcs_certtype_certificate    ;
   pc.u.certificate = AMS2 -> u.certificate; 

   pkcs_cert_key pckX;
   pckX.certificate = pc;
   pckX.privateKey = AMSX-> privateKey ;

   pkcs_cert_key pck;

   pck.certificate = pc;
   pck.privateKey = AMS2-> privateKey ;
   pkcs_cert_keys pcks;
   pcks.count = 1;
   pkcs_cert_key keys[2]= {pck,pckX};
   pcks.certKeys= &pck; // &keys[0];
   
   gsk_buffer oBuffer;

    rc = gsk_make_signed_data_msg ( 
     1 , //                     version, 
     x509_alg_sha256Digest,  // x509_algorithm_type     digest_algorithm, 
     0 , // gsk_boolean             include_certificates, 
     &pcks, // pkcs_cert_keys *        signer_certificates, 
     NULL, //pkcs_certificates *     ca_certificates, 
     &buffer, //sk_buffer *            data, 
     &oBuffer ); //k_buffer *            stream); 
     #ifdef no
   // rc = gsk_make_signed_data_content_extended( 
   rc = gsk_make_signed_data_msg_extended(
    po, // gsk_process_option         process_option, 
  bbbb  2, // int                        version, 
    // x509_alg_sha256WithRsaEncryption , // x509_algorithm_type        digest_algorithm, 
   x509_alg_sha256Digest,   
    1, // gsk_boolean                include_certificates, 
    &pcks, //pkcs_cert_keys *           signer_certificates, 
    NULL, //pkcs_certificates *        ca_certificates, 
    &buffer,  //&pci,// pkcs_content_info *        content_data, 
    NULL, //gsk_attributes_signers *   attributes_signers, 
    &oBuffer//  & output //pkcs_content_info *        content_info); 
   );b

   #endif

  printf("????????????????? %d %d\n",__LINE__,rc); 
   if (rc != 0)
  {
     printf("signit %d gsk_make_signed_data_msg_extended: %8.8x %s\n", 
      __LINE__,rc, gsk_strerror(rc));
     return ;
  } 
  else
  {
   int llz = oBuffer.length;
   printf("%d buffer length %u\n",__LINE__,llz);
   if (oBuffer.length > 1000000) return;
   printHex(stdout,oBuffer.data, llz);
   printASN(oBuffer.data, llz,1);
  }
  #ifdef delete
  if (rc == 0)
  {
   
   printType(output.type);
   
   // printHex(stdout,&output.type,8);

   // printContentType(&output.contentType);
   //printf(" contentype\n");
   // printHex(stdout,&output.contentType,sizeof(output.contentType ));
   printf("Data\n");
   // printHex(stdout,output.content.data,output.content.length);
  
  } 

  

  printf("============================== %d\n",__LINE__);
  int processedLength; 
  processedLength = printASN(output.content.data,output.content.length,1); // initial offset 1
  if ( processedLength < 0) 
     printf("Return code from printASN %d\n",processedLength);
 // rc = unsign(&output);

  #endif 
  
  
}

//! 