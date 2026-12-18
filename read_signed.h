// #include  <print.h>
int  read_signed(gsk_buffer pInData)
{
    printf("....read_signed the data\n"); 
    gsk_status gskrc ; 
    gsk_process_option po; 
    po.enforce_keyusage = 0; 
    po.enforce_content_length = 0; 
    po.enforce_keyparity = 0; 
    po.create_detached_signature  = 0; 
    gsk_buffer outData;                                                             
    pkcs_certificates userCerts; 
    pkcs_certificates signerCerts; 
    gsk_boolean ul = 0; // were local certificates used?
    gsk_attributes_signers as; 

    // read the signature using local certificates
    gskrc = gsk_read_signed_data_msg_extended( 
         po, // no option 
         NULL, // &certs, // NULL,  // no local certificates provided / local_certificates, 
         &pInData,  // stream
         &ul, // Set if certs were set locally or not 
         &userCerts, // returened cert not needed // msg_certificates 
         &signerCerts, // signer_certificates 
         &as, // attrbute signers 
         &outData);  // user data returned;
    if (gskrc == 0)  
    { 
        // printf("gsk_read_signed_data_msg_extended worked\n"); 
        printf("Use local certificates %i\n",ul);
        printf(" Message content suppressed\n");
        ///printHex(stdout,outData.data,outData.length); 

        printf("====Local certs===\n");
        print_certs(&userCerts);
        printf("====SIGNER CERTIFICATES\n");

        print_certs(&signerCerts);
        printf("Attributes_signers\n");
        printf("==================\n");
        print_gsk_attributes_signers(&as);
     } 
     else 
     { 
         printf("gsk_read_signed_data_msg_extended. %8.8x %s\n",gskrc,gsk_strerror(gskrc)); 
         return 8; 
     } 

  return 0;
                                                                                                         
}