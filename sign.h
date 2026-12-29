printf("....SIGN the data\n"); 
                                                                                      
//  pRecord points to the default record 
gsk_buffer indata; 
gsk_buffer outdata; 
indata.data = "ABCDEF"; 
indata.length = 6; 
outdata.data  ="OUTDATA "; 
outdata.length = 6 ; 
                                                                                      
pkcs_certificate cert; 
cert.type = pkcs_certtype_certificate  ; 
cert.u. certificate = pRecord -> u.certificate;   

pkcs_certificate cert384; 
cert384.type = pkcs_certtype_certificate  ; 
cert384.u. certificate = pRecord384 -> u.certificate;   


pkcs_cert_key cert_key[2]; 
                                                                                      
cert_key[0].certificate =  cert; 
cert_key[0].privateKey  =  pRecord -> privateKey; 
                                                  
cert_key[1].certificate =  cert384; 
cert_key[1].privateKey  =  pRecord384 -> privateKey; 
                                                                                      
pkcs_cert_keys cert_private_keys; 
cert_private_keys.count = 2; 
cert_private_keys.certKeys = &cert_key[0]; 
   
                                                                                      
//pkcs_certificate cert; 
//cert.type = pkcs_certtype_certificate  ; 
//cert.u. certificate = pRecord -> u.certificate; 
gsk_process_option po; 
po.enforce_keyusage = 0; 
po.enforce_content_length = 0; 
po.enforce_keyparity = 0; 
po.create_detached_signature  = 0; 
printf("??????????????????????????????????\n");
gskrc =  gsk_make_signed_data_msg_extended (po, // no option 
         0, // version 
         x509_alg_sha384Digest, // algoritm 
         1, // include certs 
         &cert_private_keys, // the cert 
         0, // no ca certs 
         &indata, 
         0, // no attrib signers 
         &outdata); 
                                                                                                 
if (gskrc == 0) 
   printf("gsk_make_signed_data_msg_extended worked\n"); 
else 
{ 
    printf("gsk_make_signed_data_msg_extended. %8.8x %s\n",gskrc,gsk_strerror(gskrc)); 
    return 8; 
} 
printf("Outdata length %i\n",outdata.length); 
printHex(stdout,outdata.data,outdata.length); 
    
pkcs_certificates certs; 
certs.count = 1;
certs.certificates = &cert;

gsk_boolean ul; // were local certificates used?
// gsk_attributes_signers as; 

gsk_buffer temp;  // process the data into temp.
gsk_attributes_signers as; 

#ifdef skip 
// read the signature using local certificatesb
gskrc = gsk_read_signed_data_msg_extended( 
         po, // no option 
         &certs, // NULL,  // no local certificates provided / local_certificates, 
         &outdata,  // streadm 
         &ul, // Set if certs were set locally or not 
         NULL, // returened cert not needed // msg_certificates 
         NULL, // signer_certificates 
         &as, // attrbute signers 
         &temp); 
     if (gskrc == 0) 
     { 
         printf("gsk_read_signed_data_msg_extended worked\n"); 
         printf("Use local certificates %i\n",ul);
         printHex(stdout,temp.data,temp.length); 
     } 
     else 
     { 
         printf("gsk_read_signed_data_msg_extended. %8.8x %s\n",gskrc,gsk_strerror(gskrc)); 
         return 8; 
     } 
// return the certificates as well
#endif
pkcs_certificates msgcerts;
pkcs_certificates signercerts;

gskrc = gsk_read_signed_data_msg_extended( 
         po, // no option 
         &certs, //use local_certificates, 
         &outdata,  // stream 
         &ul, // Set if certs were set locally or not 
         &msgcerts,  // returned cert  
         &signercerts, // signer_certificates 
         &as, // attrbute signers 
         &temp); 
if (gskrc == 0) 
{ 
    
    
    printf("gsk_read_signed_data_msg_extended worked\n"); 
    printf("Use local certificates %i\n",ul);
    printHex(stdout,temp.data,temp.length); 

    printf("====Local certs===\n");
    print_certs(&certs);
    printf("====CERTIFICATES IN THE MESSAGE===\n");
    // print_pkcs_certificates(&msgcerts);

    print_certs(&msgcerts);
    printf("====Signer's certificates\n");
    print_certs(&signercerts);
    // print_pkcs_certificates(&signercerts);
    printf("Attributes_signers\n");
    printf("==================\n");
    print_gsk_attributes_signers(&as);

    
} 
else 
{ 
    printf("gsk_read_signed_data_msg_extended. %8.8x %s\n",gskrc,gsk_strerror(gskrc)); 
    return 8; 
}                                                                                                           
    
                                                                                                          
 gsk_free_record(pRecord); // returns void 