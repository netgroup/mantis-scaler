#!/bin/bash
for file in sdb1/virussign_2024_06_09/*
do
	    if  $(file $file | grep -q DLL); then
		echo $(file $file)
		rm -f $file
            fi
done
