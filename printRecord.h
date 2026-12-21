void printRingInfo( gskdb_record * pRecord)
{
    char * v = "";
    //printf("Record Type %hi\n",pRecord ->recordType);
    switch(pRecord ->recordType)
    {    
        ifcase(gskdb_rectype_keyPair)
        ifcase(gskdb_rectype_certificate)
        ifcase(gskdb_rectype_certKey)
    }  
    printf("Information from the keyring\n"); 
    printf("  Record Type:%s (%hi)\n",v+14,pRecord ->recordType);  // past the gskdb_rectype_
    //printf("Record Flags %2.2x\n",pRecord ->recordFlags);
    if ( pRecord ->recordFlags && GSKDB_RECFLAG_TRUSTED == GSKDB_RECFLAG_TRUSTED) 
        printf("  Trusted\n");
    else
       printf("  Not trusted\n");
    
    if (pRecord ->recordFlags && GSKDB_RECFLAG_DEFAULT == GSKDB_RECFLAG_DEFAULT) 
        printf("  Default\n");

    printf("  Record ID %i\n",pRecord ->recordId);
    printf("  Record Issuer ID %i\n",pRecord ->issuerRecordId );
    printf("  Record Label %s\n",pRecord ->recordLabel);
    if (pRecord -> privateKey.privateKey.length == 0)
        printf("  The private key is NOT visible to this userid\n");
    else
        printf("  The private key is visible to this userid\n");

    printf("\n"); // dividing blank line 
}
