
int  readr( char * data, int length);
char *  printASN(char *  inData, int lData, int inIndent);




printf("....Encrypt the data\n"); 
                                                                                      
//  pRecord points to the default record 
gsk_buffer indata; 
gsk_buffer outdata; 
indata.data = "ABCDEF"; 
indata.length = 6; 
outdata.data  ="OUTDATA "; 
outdata.length = 6 ; 
                                                                                      
pkcs_certificate cert[2]; 
cert[0].type = pkcs_certtype_certificate  ; 
cert[0].u. certificate = pRecord -> u.certificate;  
cert[1].type = pkcs_certtype_certificate  ; 
cert[1].u. certificate = pRecord384 -> u.certificate;    

pkcs_certificate cert384; 
cert384.type = pkcs_certtype_certificate  ; 
cert384.u. certificate = pRecord384 -> u.certificate;   


pkcs_cert_key cert_private_key[2]; 
                                                                                      
cert_private_key[0].certificate =  cert[0]; 
//cert_private_key[0].privateKey  = 0; 
cert_private_key[0].privateKey  =  pRecord -> privateKey;

                                                  
cert_private_key[1].certificate =  cert384;
cert_private_key[1].privateKey  =  pRecord384 -> privateKey;  
// cert_private_key[1].privateKey  =  0; 
                                                                                      
pkcs_cert_keys cert_private_keys; 
cert_private_keys.count = 2; 
cert_private_keys.certKeys = &cert_private_key[0]; 
   
                                                                                      
//pkcs_certificate cert; 
//cert.type = pkcs_certtype_certificate  ; 
//cert.u. certificate = pRecord -> u.certificate; 
gsk_process_option po; 
po.enforce_keyusage = 0; 
po.enforce_content_length = 0; 
po.enforce_keyparity = 0; 
po.create_detached_signature  = 0; 

pkcs_session_key session_key;
session_key.encryptionType =  x509_alg_chaCha20Poly1305 ;
session_key.encryptionKey.length=16;
// A new key will be generated and returned in this parameter if the key address is NULL.
session_key.encryptionKey.data = NULL;

pkcs_certificates recipientCerts; 
recipientCerts.count = 2;
recipientCerts.certificates = &cert[0];

//x509_alg_aesCbc128                  = 66,  /* 2.16.840.1.101.3.4.1.2    */          
// x509_alg_aesCbc256                  = 67,  /* 2.16.840.1.101.3.4.1.42   */    
// x509_alg_chaCha20Poly1305           = 68,  /*                           */    
// gskrc =  gsk_make_signed_data_msg_extended (po, // no option 
int j;
//int length = 7;
printf("------------------------------\n");
//for (j=60;j < 70; j++)
//{
    session_key.encryptionType =  x509_alg_aesCbc256 ;
    session_key.encryptionKey.length=32;
    gskrc = gsk_make_enveloped_data_msg_extended(
                po,  // options
                0, // version 
                &session_key,  // session key  returned
                & recipientCerts,  // recipients public keys  
                &indata, 
                &outdata); 
                                                                                                        
        if (gskrc == 0) 
        printf("!%d %d gsk_make_enveloped_data_msg_extended worked\n",j,length); 
        else 
        { 
            printf("%d %d gsk_make_enveloped_data_msg_extended. %8.8x %s\n",j,length,
                gskrc,gsk_strerror(gskrc)); 
          //  return 8; 
        } 

// }

// cert_key[0].privateKey  =  pRecord -> privateKey;
// cert_key[1].privateKey  =  pRecord384 -> privateKey; 
printf("Outdata length %i\n",outdata.length); 
printHex(stdout,outdata.data,outdata.length); 
   
//pkcs_certificates recipientCerts; 
//recipientCerts.count = 1;
//recipientCerts.certificates = &cert;

  readr(outdata.data,outdata.length); 
  printf("\n Print the encoded \n");
  printASN(outdata.data,outdata.length,1);
  printf("===done printasn\n");


x509_algorithm_type algorithm_type;
gsk_size keySize;



gskrc = gsk_read_enveloped_data_msg_extended (                                 
    po,        //  gsk_process_option          process_option,                                   
    &cert_private_keys, // pkcs_cert_keys *            recipient_keys,                                   
    &outdata, //gsk_buffer *                stream,                                           
    &algorithm_type, // x509_algorithm_type *       encryption_algorithm,                             
    &keySize,// gsk_size *                  key_size,                                         
    &indata);//gsk_buffer *                data);                                            
                                                                                  

if (gskrc == 0) 
{ 
    
    
    printf("gsk_read_enveloped_data_msg_extended worked\n"); 

    printHex(stdout,indata.data,indata.length); 
    printf("algorithm type %d\n",algorithm_type);
    printf("keysize %d\n",keySize);
} 
else 
{ 
    printf("gsk_read_enveloped_data_msg_extended. failed %8.8x %s\n",gskrc,gsk_strerror(gskrc)); 
    return 8; 
}   

    
                                                                                                          
// gsk_free_record(pRecord); // returns void 