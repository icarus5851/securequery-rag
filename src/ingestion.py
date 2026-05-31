import os
from langchain_community.document_loaders import PyPDFLoader
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_chroma import Chroma
from langchain_community.embeddings import FastEmbedEmbeddings


BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_DIR = os.path.join(BASE_DIR, "chroma_db")

def ingest_documents():
    print("Starting document ingestion process...")
    raw_documents = []
    
    for filename in os.listdir(DATA_DIR):
        if filename.endswith(".pdf"):
            print(f"--> Extracting text from: {filename}")
            file_path = os.path.join(DATA_DIR, filename)
            
            loader = PyPDFLoader(file_path)
            raw_documents.extend(loader.load())
            
    text_splitter = RecursiveCharacterTextSplitter(
        chunk_size=1000,      
        chunk_overlap=200,    
        length_function=len
    )
    
    print("--> Chunking text to preserve token limits...")
    document_chunks = text_splitter.split_documents(raw_documents)
    print(f"--> Successfully created {len(document_chunks)} chunks.")
    print("--> Initializing local embedding model...")
    embedding_function = FastEmbedEmbeddings(model_name="sentence-transformers/all-MiniLM-L6-v2")

    print("--> Storing vectors in local ChromaDB...")
    db = Chroma.from_documents(
        documents=document_chunks, 
        embedding=embedding_function, 
        persist_directory=DB_DIR
    )
    
    print("\nIngestion complete. Secure database saved to /chroma_db")

if __name__ == "__main__":
    ingest_documents()