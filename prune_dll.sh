#!/bin/bash
for file in malware_samples_virussing/*
do
	    if  $(file $file | grep -q DLL); then
		echo $(file $file)
		rm -f $file
            fi
done
