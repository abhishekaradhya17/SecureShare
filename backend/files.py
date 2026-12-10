import os
import uuid
import asyncio
import json
from datetime import datetime
from pathlib import Path

from fastapi import (
    APIRouter,
    Depends,
    UploadFile,
    File as FastAPIFile,
    HTTPException
)

from ai_security.scanner import scan_uploaded_file
from fastapi.responses import FileResponse

from sqlalchemy.orm import Session

from database import get_db
from models import (
    File as FileModel,
    User,
    FileShare
)

from dependencies import get_current_user

from pydantic import BaseModel


router = APIRouter(
    prefix="/api/files",
    tags=["Files"]
)


UPLOAD_FOLDER = "uploads"

os.makedirs(
    UPLOAD_FOLDER,
    exist_ok=True
)



@router.post("/upload")
async def upload_file(
    file: UploadFile = FastAPIFile(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file selected")

    unique_filename = str(uuid.uuid4()) + "_" + os.path.basename(file.filename)
    file_path = os.path.abspath(os.path.join(UPLOAD_FOLDER, unique_filename))

    try:
        with open(file_path, "wb") as buffer:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                buffer.write(chunk)
    except Exception:
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(status_code=500, detail="Failed to save uploaded file")
    finally:
        await file.close()

    scan_result = await asyncio.to_thread(scan_uploaded_file, file_path)

    overall = scan_result.get("overall_status")
    clamav = scan_result.get("clamav_scan", {})
    ember = scan_result.get("ember_ai_scan", {})
    pdf_validation = scan_result.get("pdf_validation")

    extension = Path(file.filename).suffix.lower()
    is_pdf = extension == ".pdf"
    is_image = extension in {".jpg", ".jpeg", ".png"}

    image_validation = scan_result.get("image_validation")

    if overall == "threat_detected":
        stored_status = "threat_detected"

    elif is_pdf:
        if (
            overall == "no_known_threat_detected"
            and clamav.get("scan_status") == "completed"
            and clamav.get("prediction") == "no_known_threat_detected"
            and isinstance(pdf_validation, dict)
            and pdf_validation.get("scan_status") == "completed"
        ):
            stored_status = "clean"
        else:
            stored_status = "scan_incomplete"

    elif is_image:
        if (
            overall == "no_known_threat_detected"
            and clamav.get("scan_status") == "completed"
            and clamav.get("prediction") == "no_known_threat_detected"
            and isinstance(image_validation, dict)
            and image_validation.get("scan_status") == "completed"
        ):
            stored_status = "clean"
        else:
            stored_status = "scan_incomplete"

    else:
        if (
            overall == "no_known_threat_detected"
            and clamav.get("scan_status") == "completed"
            and clamav.get("prediction") == "no_known_threat_detected"
            and ember.get("scan_status") == "completed"
            and ember.get("prediction") == "low_malicious_score"
        ):
            stored_status = "clean"
        else:
            stored_status = "scan_incomplete"

    scan_result["stored_status"] = stored_status

    new_file = FileModel(
        filename=file.filename,
        stored_filename=unique_filename,
        file_path=file_path,
        owner_id=current_user.id,
        scan_status=stored_status,
        scan_result=json.dumps(scan_result),
        scanned_at=datetime.utcnow()
    )

    try:
        db.add(new_file)
        db.commit()
        db.refresh(new_file)
    except Exception:
        db.rollback()
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(
            status_code=500,
            detail="Failed to save file information"
        )

    return {
        "message": "File uploaded successfully",
        "file_id": new_file.id,
        "filename": new_file.filename,
        "owner_id": current_user.id,
        "scan_status": new_file.scan_status,
        "ai_scan": scan_result
    }



@router.get("/my-files")
def get_my_files(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    files = db.query(FileModel).filter(
        FileModel.owner_id == current_user.id,
        FileModel.deleted_at.is_(None)
    ).all()

    results = []

    for file in files:
        try:
            scan_details = json.loads(file.scan_result) if file.scan_result else None
        except (json.JSONDecodeError, TypeError):
            scan_details = None

        results.append({
            "id": file.id,
            "filename": file.filename,
            "owner_id": file.owner_id,
            "scan_status": file.scan_status,
            "scanned_at": (
                file.scanned_at.isoformat()
                if file.scanned_at else None
            ),
            "scan_result": scan_details
        })

    return results

@router.get("/bin")
def get_deleted_files(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    files = db.query(FileModel).filter(
        FileModel.owner_id == current_user.id,
        FileModel.deleted_at.isnot(None)
    ).all()

    results = []

    for file in files:
        try:
            scan_details = (
                json.loads(file.scan_result)
                if file.scan_result else None
            )
        except (json.JSONDecodeError, TypeError):
            scan_details = None

        results.append({
            "id": file.id,
            "filename": file.filename,
            "owner_id": file.owner_id,
            "scan_status": file.scan_status,
            "deleted_at": (
                file.deleted_at.isoformat()
                if file.deleted_at else None
            ),
            "scan_result": scan_details
        })

    return results

@router.post("/{file_id}/delete")
def delete_file(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    file = db.query(FileModel).filter(
        FileModel.id == file_id,
        FileModel.owner_id == current_user.id
    ).first()

    if file is None:
        raise HTTPException(
            status_code=404,
            detail="File not found"
        )

    if file.deleted_at is not None:
        raise HTTPException(
            status_code=400,
            detail="File is already in the Recycle Bin"
        )

    file.deleted_at = datetime.utcnow()

    db.commit()

    return {
        "message": "File moved to Recycle Bin successfully",
        "file_id": file.id,
        "filename": file.filename
    }


@router.post("/{file_id}/restore")
def restore_file(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    file = db.query(FileModel).filter(
        FileModel.id == file_id,
        FileModel.owner_id == current_user.id
    ).first()

    if file is None:
        raise HTTPException(
            status_code=404,
            detail="File not found"
        )

    if file.deleted_at is None:
        raise HTTPException(
            status_code=400,
            detail="File is not in the Recycle Bin"
        )

    file.deleted_at = None

    db.commit()

    return {
        "message": "File restored successfully",
        "file_id": file.id,
        "filename": file.filename
    }

@router.delete("/{file_id}/permanent")
def permanently_delete_file(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    file = db.query(FileModel).filter(
        FileModel.id == file_id,
        FileModel.owner_id == current_user.id
    ).first()

    if file is None:
        raise HTTPException(
            status_code=404,
            detail="File not found"
        )

    if file.deleted_at is None:
        raise HTTPException(
            status_code=400,
            detail="Move the file to the Recycle Bin before permanently deleting it"
        )

    # Remove the physical file first.
    if os.path.exists(file.file_path):
        try:
            os.remove(file.file_path)
        except OSError:
            raise HTTPException(
                status_code=500,
                detail="Could not permanently delete the physical file"
            )

    try:
        # Remove associated sharing records.
        db.query(FileShare).filter(
            FileShare.file_id == file.id
        ).delete(synchronize_session=False)

        # Remove the database file record.
        db.delete(file)
        db.commit()

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to permanently delete file information"
        )

    return {
        "message": "File permanently deleted",
        "file_id": file_id
    }


@router.get("/download/{file_id}")
def download_file(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    # Find the file
    file = db.query(FileModel).filter(
        FileModel.id == file_id
    ).first()

    if file is None:
        raise HTTPException(
            status_code=404,
            detail="File not found"
        )

    if file.deleted_at is not None:
        raise HTTPException(
            status_code=404,
            detail="This file is in the Recycle Bin"
        )

    # Security check 1: File must have passed security checks
    if file.scan_status != "clean":
        raise HTTPException(
            status_code=403,
            detail=(
                "Download blocked: this file has not passed the required "
                "security checks. Current status: "
                + str(file.scan_status)
            )
        )

    # Security check 2: Allow the owner or an authorized recipient
    is_owner = file.owner_id == current_user.id

    is_shared_with_user = db.query(FileShare).filter(
        FileShare.file_id == file.id,
        FileShare.receiver_id == current_user.id
    ).first() is not None

    if not is_owner and not is_shared_with_user:
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to download this file"
        )

    # Check whether the physical file exists
    if not os.path.exists(file.file_path):
        raise HTTPException(
            status_code=404,
            detail="Physical file not found"
        )

    return FileResponse(
        path=file.file_path,
        filename=file.filename,
        media_type="application/octet-stream"
    )



class ShareFileRequest(BaseModel):

    file_id: int
    receiver_id: int

@router.post("/share")
def share_file(
    request: ShareFileRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):

    # Find the file
    file = db.query(FileModel).filter(
        FileModel.id == request.file_id
    ).first()

    if file is None:

        raise HTTPException(
            status_code=404,
            detail="File not found"
        )

    if file.deleted_at is not None:
        raise HTTPException(
            status_code=403,
            detail="Cannot share a file that is in the Recycle Bin"
        )

    
    # Make sure the current user owns the file
    if file.owner_id != current_user.id:
        raise HTTPException(
            status_code=403,
            detail="You can only share your own files"
        )

    # Only allow sharing files that passed the security checks
    if file.scan_status != "clean":
        raise HTTPException(
            status_code=403,
            detail=(
                "Sharing blocked: this file has not passed the required "
                "security checks. Current status: "
                + str(file.scan_status)
            )
        )



    # Check receiver exists
    receiver = db.query(User).filter(
        User.id == request.receiver_id
    ).first()

    if receiver is None:

        raise HTTPException(
            status_code=404,
            detail="Receiver user not found"
        )


    # Don't allow sharing with yourself
    if receiver.id == current_user.id:

        raise HTTPException(
            status_code=400,
            detail="You cannot share a file with yourself"
        )


    # Check if already shared
    existing_share = db.query(FileShare).filter(
        FileShare.file_id == request.file_id,
        FileShare.receiver_id == request.receiver_id
    ).first()


    if existing_share:

        raise HTTPException(
            status_code=400,
            detail="File already shared with this user"
        )


    # Create share
    new_share = FileShare(

        file_id=request.file_id,

        sender_id=current_user.id,

        receiver_id=request.receiver_id
    )


    db.add(new_share)

    db.commit()

    db.refresh(new_share)


    return {
        "message": "File shared successfully",
        "share_id": new_share.id,
        "file_id": request.file_id,
        "sender_id": current_user.id,
        "receiver_id": receiver.id
    }

@router.get("/shared-with-me")
def get_shared_files(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):

    shares = db.query(FileShare).filter(
        FileShare.receiver_id == current_user.id
    ).all()

    result = []

    for share in shares:

        file = db.query(FileModel).filter(
            FileModel.id == share.file_id
        ).first()

        sender = db.query(User).filter(
            User.id == share.sender_id
        ).first()

        if file is None or file.deleted_at is not None:
            continue

        result.append({
            "share_id": share.id,
            "file_id": file.id,
            "filename": file.filename,
            "sender_id": share.sender_id,
            "sender_name": sender.name if sender else "Unknown",
            "scan_status": file.scan_status,
            "created_at": share.created_at,
        })

    return result