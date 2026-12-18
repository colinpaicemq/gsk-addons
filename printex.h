
void print_x509_extension_type (x509_extension_type et)
{
 char * v = "Extension_type"; // the value
 // int n = 1; // indent
 switch(et)
 {
        ifcase(x509_ext_unknown             )       
        ifcase(x509_ext_authorityInfoAccess )       
        ifcase(x509_ext_authorityKeyIdentifier )    
        ifcase(x509_ext_basicConstraints    )       
        ifcase(x509_ext_certificateIssuer   )       
        ifcase(x509_ext_certificatePolicies )       
        ifcase(x509_ext_crlDistributionPoints )     
        ifcase(x509_ext_crlNumber           )       
        ifcase(x509_ext_crlReasonCode       )       
        ifcase(x509_ext_deltaCrlIndicator   )       
        ifcase(x509_ext_extKeyUsage         )       
        ifcase(x509_ext_holdInstructionCode )       
        ifcase(x509_ext_invalidityDate      )       
        ifcase(x509_ext_issuerAltName       )       
        ifcase(x509_ext_issuingDistributionPoint )  
        ifcase(x509_ext_keyUsage            )       
        ifcase(x509_ext_nameConstraints     )       
        ifcase(x509_ext_policyConstraints   )       
        ifcase(x509_ext_policyMappings      )       
        ifcase(x509_ext_privateKeyUsagePeriod )     
        ifcase(x509_ext_subjectAltName      )       
        ifcase(x509_ext_subjectDirectoryAttributes )
        ifcase(x509_ext_subjectKeyIdentifier )      
        ifcase(x509_ext_freshestCrl         )       
        ifcase(x509_ext_inhibitAnyPolicy    )       
        ifcase(x509_ext_subjectInfoAccess   )       
        ifcase(x509_ext_hostIDMappings      )       
        ifcase(x509_ext_ocspNoCheck         )       
        ifcase(x509_ext_ocspNonce           )       
        ifcase(x509_ext_maximum             )       
    }
   printf("Extension type:%s\n", v);
}

void print_x509_extension( x509_extension * e)
{
    print_x509_extension_type(e-> type);
    // printHex(stdout,e->value.data,e -> value.length);
    print_der_nested(e->value.data,0);
        
}

void print_x509_extensions( x509_extensions * es)
{
   x509_extension *   e; // one instance      
   // int n = 1; // indentation
  int i;
  e = es-> extensions;
  for (i = 1;i <= es -> count;i++)
  { 
    printf("Extension %i\n",i);  
    printf("============\n");
    print_x509_extension(e);
    e ++;
    printf(" \n");
  }  

}