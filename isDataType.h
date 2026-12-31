int isDataType(gsk_buffer * inputData, int * cms_version )
{
 // inputData.data = inData;
  //inputData.length = lData; 
  pkcs_content_type content_type;
  gsk_oid  oid;
  
  int mycms_version;
  gsk_status rc;
  rc = gsk_get_content_type_and_cms_version( 
    inputData,     // gsk_buffer *                content_info, 
    & content_type,           // pkcs_content_type *         content_info_type, 
    & oid,         // gsk_oid *                   content_info_oid, 
    &mycms_version); // int *                       cms_version); 

  if (rc != 0)
  {  printf("File %s line %d:gsk_get_content_type_and_cms_version %d %8.8x %s\n",
    __FILE__,__LINE__, rc,rc,gsk_strerror(rc));   
      return  0;
  }
  *cms_version = mycms_version;

  // printf("%s %d ... CMS version %d\n",__FILE__,__LINE__,mycms_version);
  return content_type;
}