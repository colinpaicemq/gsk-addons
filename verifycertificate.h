int verifycertificate(gsk_handle hRing,x509_certificate * pCert) 
{
  gsk_status rc =9;
  gskdb_data_source dataSource;
  dataSource.type = gskdb_source_key_database ; // keyring 
  dataSource.flags = 0;
  dataSource.u.handle  = hRing;


//  dataSource.type = gskdb_source_trusted_certs ;
//  dataSource.flags = 0;
//  dataSource.u.certs  = certificates;
  
  gskdb_data_sources  dataSources;
  dataSources.count = 1;
  dataSources.sources = & dataSource;

  gsk_int32 issuerRecordId;
  rc = gsk_validate_certificate_mode (
    & dataSources,
    pCert,
    0, // accept root
    & issuerRecordId, // issuer id
    GSKCMS_CERT_VALIDATION_MODE_ANY,
    0); 

  if (rc == 0)
     printf("gsk_validate_certificate_mode: rc 0\n");
  else
    printf("gsk_validate_certificate_mode file %s line %d:%8.8x %s\n",
      __FILE__,__LINE__,
        rc, gsk_strerror(rc));
  // printf("Exit %s %: rc %d\n",__FILE__,__LINE__,rc);
  return rc;
}