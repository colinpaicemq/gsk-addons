 //void unsign(char * pBuffer, int lData)
 int  unsign(pkcs_content_info * input )
 {
  printf("\n\n\n UNSIGN \n\n");
   gsk_status rc ; 
   gsk_process_option po = {0,0,0,0}; // enforce key has ensigning attributes
  
  #ifdef del
   pkcs_content_info pci;
   pci.type =  pkcs_content_signedData ;
   pci.contentType = 0  ;
   pci.content = buffer;
  #endif
   int usedLocally = 0;
   
   pkcs_certificates messageCerts;
   pkcs_certificates signerCerts;
   pkcs_content_info output;

   rc  = gsk_read_signed_data_content_extended ( 
    po, // gsk_process_option         process_option, 
    NULL, // none ...pkcs_certificates *        local_certificates, 
    input, // pkcs_content_info *        content_info, 
    &usedLocally , //  *              used_local, 
    &messageCerts, //pkcs_certificates *        msg_certificates, 
    &signerCerts,  // pkcs_certificates *        signer_certificates, 
    NULL, // gsk_attributes_signers *   attributes_signers, 
    &output // pkcs_content_info *        content_data); 
   ); 

  printf("gsk_read_signed_data_content_extended  b%8.8x %s\n", rc, gsk_strerror(rc));
  if ( rc != 0)
  {
    return rc;
  }
  if (rc == 0)
  {
    printType(output.type);
    //  fix printContentType(&output.contentType);
    printf("Data\n");
    //printHex(stdout,output.content.data,output.content.length);
    printHex(stdout,output.content.data,32);
  }
  int iLoop;
  printf("===MESSAGE CERTS===\n");
  for (iLoop = 0; iLoop < messageCerts.count; iLoop++)
  {
     pkcs_certificate *    pCertificate;
     pCertificate = & messageCerts.certificates[iLoop];
     printCertInfo(& (pCertificate -> u.certificate));
  }

  printf("===SIGNER CERTS===\n");
  for (iLoop = 0; iLoop < messageCerts.count; iLoop++)
  {
     pkcs_certificate *    pCertificate;
     pCertificate = & messageCerts.certificates[iLoop];
     printCertInfo(& (pCertificate -> u.certificate));
  }
  return 0;
}
 