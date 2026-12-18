//  Various print utilities



char * blanks = "                                             ";

#define ifcase(value) case value: v = #value; break;

void print_x509_algorithm_type( x509_algorithm_type ai,int n)
{

    char * v = "algorithm_type"; // the value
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
                                                                

    }
   printf("%*.*s Certificate algorithm %s\n",
        n,n,blanks,
        v);
}

int ccpformattime(struct tm * timeval, 
                         char * dest) 
{ 
// strftime(dest,18,"%y%m%d%H%M%SZ\n",timeval); 
 strftime(dest,18,"%y/%m/%d %H:%M:%SZ\0n",timeval); 
} 

void print_ascii(gsk_buffer b,int n)
{
    char ascii_tab[256] = ASCII_STRING ; 
    char * p = (char * ) b.data;
    for (int i = 0; i< b.length; i++ )
    {
        * (p + i)   = ascii_tab[ *( p+ i)];
    }
    printf("%*.*s Asciistring??. %*.*s\n",
        n,n,blanks,
        b.length,b.length,b.data);
    // printf("%*.*s\n",b->length,b->length,b ->data);
}

#ifdef no 

void print_x509_attribute(x509_attribute *  xa,int n)
{
    printf("%*.*s x509_attribute.attributeType. %hd\n",
        n,n,blanks,
        xa -> attributeType); 
    //print_x509_attribute_value(xa -> values,n+1):

}

void print_x509_string_type( x509_string_type st,int n)
{
  char * v = "Uncecognised string type"; // the value
    switch(st)
    {
        ifcase(x509_string_unknown     )
        ifcase(x509_string_printable   )
        ifcase(x509_string_visible     )
        ifcase(x509_string_teletex     )
        ifcase(x509_string_ia5         )
        ifcase(x509_string_utf8        )
        ifcase(x509_string_bmp         )
        ifcase(x509_string_universal   )

    }
   printf("%*.*s x509_String Type %s\n",
        n,n,blanks,
        v);
}

void print_x509_attribute_value(x509_attribute_value * xav,int n  )
{
    //printf("%*.*s x509_attribute_value.stringType. %hd\n",
    //    n,n,blanks,
    //    xav-> stringType); 
    print_x509_string_type(xav-> stringType,n);
    printHex(stdout,xav->value.data,xav->value.length);    

}



void  print_x509_rdn_attribute(x509_rdn_attribute * xra,int n)
{
    printf("%*.*s rdn_attribute.attributeType. %hd\n",
        n,n,blanks,
        xra-> attributeType); 
     printf("%*.*s rdn_attribute.stringType. %hd\n",
        n,n,blanks,
        xra-> attributeType);     
    //rintf("%*.*s rdn_attribute.count. %d\n",
    //    n,n,blanks,
    //    xra-> count); 
    printHex(stdout,xra->name.data,xra->name.length);
    print_ascii(xra-> name,n+1);
    // print_x509_attribute(xra-> attributes,n+1);        
}

void print_x509_rdn(x509_rdn * xr,int n)
{
    printf("%*.*s x509_rdn.count. %d\n",
        n,n,blanks,
        xr -> count); 
    x509_rdn_attribute *  a =  xr -> attributes;
    for (int i = 0;i < xr -> count;i++ )   
    {
        printf("?? print_x509_rdn %i\n",i);
        print_x509_rdn_attribute(a,n+1);
        a++;
    }    


}
void  print_x509_rdn_sequence( x509_rdn_sequence * xrseq,int n)
{
    printf("%*.*s x509_rdn_sequence.count. %d\n",
        n,n,blanks,
        xrseq-> count); 
    x509_rdn * x = xrseq-> rdns;
    for (int i = 0;i < xrseq-> count;i++)
    {    
        print_x509_rdn(x,n);
        x++;
    }    
}


void print_x509_name_type( x509_name_type nt,int n)
{
    char * v = ""; // the value
    switch(nt)
    {
       ifcase(x509_name_unknown)
       ifcase(x509_name_dn)
    }
   printf("%*.*s x509_name type%s\n",
        n,n,blanks,
        v);
}
void print_x509_name( x509_name * px509_name, int n)
{
    printf("??????print_x509_name???????\n");
   //printf("%*.*s x509_name.type. %hd\n",
   // n,n,blanks,
   // px509_name-> type); 
   print_x509_name_type(px509_name-> type,n+1);
   print_x509_rdn_sequence(&px509_name-> u.dn,n+1);
}

void print_x509_algorithm_identifier(  x509_algorithm_identifier * xai,int n)
{
   printf("%*.*s x509_algorithm_type.type %hd\n",
    n,n,blanks,
    xai-> type);
   // the id  in format 1.2.2.2 is boring.
   //printf("x509_algorithm_type.identifier\n");
   //printHex(stdout,&xai->identifier, sizeof(xai -> identifier));
   printf("%*.*s x509_algorithm_type.parameter\n",n,n,blanks);
   printHex(stdout,xai->parameter.data,xai -> parameter.length);
}

void print_x509_tbs_certificate(x509_tbs_certificate * xtbsc, int n)
{
    printf("%*.*s x509_tbs_certificate.version %hd\n",
       n,n,blanks,
       xtbsc-> version);
    printf("%*.*s x509_tbs_certificate.serial %hd\n",
       n,n,blanks);
    printHex(stdout,xtbsc->serialNumber.data,xtbsc-> serialNumber.length);
    print_x509_algorithm_identifier(&xtbsc-> signature,n+1);
    printf("%*.*s x509_tbs_certificate.issuer\n",
       n,n,blanks);

    print_x509_name(&xtbsc ->  issuer,n+1);

    printf("%*.*s x509_tbs_certificate.timeval ?????\n",
       n,n,blanks);


    printf("%*.*s x509_tbs_certificate.subject\n",
       n,n,blanks);

    print_x509_name(&xtbsc ->  subject,n+1);

}

void print_x509_certificate(x509_certificate * pxc,int n)
{
    printf("++++++92+++++++++++\n");
    printf("%*.*sx509_certificate.tbsCertificate\n",n,n,blanks);
    print_x509_tbs_certificate(&pxc-> tbsCertificate,n+1);
    // printHex(stdout,&pxc-> tbsCertificate,sizeof(pxc-> tbsCertificate) );
    print_x509_algorithm_identifier(& pxc-> signatureAlgorithm,n+1 );
    printf("%*.*s x509_certificate.Size of signatureValue %i\n",
        n,n,blanks,
        pxc -> signatureValue.length);
    printHex(stdout,pxc -> signatureValue.data, pxc -> signatureValue.length/8);
    printf("%*.*s x509_certificate.Size derCertificate %i\n",n,n,blanks,
        pxc -> derCertificate.length);
    // printHex(stdout,pxc -> derCertificate.data, pxc -> derCertificate.length);
}


void print_pkcs_certificate(pkcs_certificate * pc, int n)
{
    printf("++++++++++++++++++++++++++++++++\n");
    printf("%*.*s print_pkcs_certificate type %hd\n",n,n,blanks,pc-> type);
    print_x509_certificate(&pc-> u.certificate,n+1);
}

void print_pkcs_certificates(pkcs_certificates * pcs)
{
  printf("pkcs_certificates count %i \n", pcs->count);
  int i;
  pkcs_certificate * pc = & pcs-> certificates[0];
  for (i = 0; i < pcs-> count;i++)
  {
    print_pkcs_certificate(pc,1);
    pc ++;
  }  
}

#endif

void print_certs(pkcs_certificates * pcs)
{
  int i;
  pkcs_certificate * pc = & pcs-> certificates[0];

  for (i = 0; i < pcs-> count;i++)
  {
    print_cert(pc);
    pc ++;
  }  
                  
}