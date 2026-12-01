#Import Necessary Libraries

import hashlib #For Generating Hash 
import json #For Creating and Using Json Files
import os #For Directory and File Handeling

baselineFile = "baseline.json" #Highlight Baseline File//If not Exist Create

def loadBaseline():
    if os.path.exists(baselineFile):
        with open(baselineFile, "r") as file:
            return json.load(file)
    else:  
        return {}

def normalizedPath(filePath): #Returns Absolute Path
    return os.path.abspath(filePath)
    
def calculateHash(filePath): #SHA256 Hash

  with open(filePath , "rb") as file: #Open and Read File
  
    fileCon = file.read()

  fileHash = hashlib.sha256(fileCon).hexdigest()
  
  return fileHash



#Set the Baseline Hash to Compare to Later

def setBaseline(filePath):
    
  filePath = normalizedPath(filePath)
  fileHash = calculateHash(filePath)
  baseline = loadBaseline()
  baseline[filePath] = fileHash

  file = open(baselineFile, "w")
  
  json.dump(baseline, file)
  file.close()
  


#Check for File Changes by Comparing to Baseline

def checkFile(filePath):
    
    filePath = normalizedPath(filePath)
    
    if os.path.exists(baselineFile):
        
        baseline = loadBaseline()



        if os.path.exists(filePath): #Make Sure File Exists
            if filePath in baseline: #Make Sure it is in Baseline
            
                newHash = calculateHash(filePath)
                oldHash = baseline[filePath] #Retrieve from Json File

                if oldHash == newHash:
                    
                    print("File is Unchanged!\n") #Success
                    
                else:
                    print("File has been Modified!\n") #Integrity Problem
                    
            else: 
                print("File not in Baseline!\n") 
                
        else:
            
            print("File does not Exist!\n") 
            
    else: 
        print("Baseline File does not Exist!\n")


#~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

#Display Choices
print("Choose an Option:\n")
print("1. Create a Baseline\n")
print("2. Check File Integrity\n")


choice = input()

if choice == "1":
    
  filePath = input("Insert File Path")
  setBaseline(filePath)


if choice == "2":
  
  filePath = input("Insert File Path")
  checkFile(filePath)







